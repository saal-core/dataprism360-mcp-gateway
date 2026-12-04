# -*- coding: utf-8 -*-
"""Location: ./plugins/dataprism_token/dataprism_token.py
Copyright 2026
SPDX-License-Identifier: Apache-2.0

DataPrism personal MCP token plugin (DP-472).

An AI tool sends a DataPrism personal token in ``X-DataPrism-Token: dpm_...``
to ``/servers/{id}/mcp``. This plugin asks DataPrism Exchange whether the token
is valid (``POST /internal/mcp-tokens/introspect``) and gets back a short-lived
Keycloak access token of the token's owner. It adds that token as
``Authorization: Bearer`` and removes ``X-DataPrism-Token``, so MCP
authentication, the Policy Manager plugin and the upstream server see an
ordinary user token. The dpm_ token never goes past this plugin.

The token travels in its own header, not in ``Authorization``: with
``PLUGINS_CAN_OVERRIDE_AUTH_HEADERS=false`` a plugin may add ``Authorization``
but not replace one the client sent. When this plugin fails, the request has
no ``Authorization`` and MCP authentication answers 401 (fail closed).

Exchange is called with a client-credentials token of the gateway's Keycloak
client (``SSO_KEYCLOAK_CLIENT_ID``); Exchange accepts only that client's
service account.

Hook: http_pre_request
"""

# Future
from __future__ import annotations

# Standard
import hashlib
import logging
import re
import time
import zlib
from collections import OrderedDict
from typing import Optional

# Third-Party
import httpx
from pydantic import BaseModel

# First-Party
from cpex.framework import HttpHeaderPayload, HttpPreRequestPayload, Plugin, PluginConfig, PluginContext, PluginResult

logger = logging.getLogger(__name__)

TOKEN_HEADER = "x-dataprism-token"
_PREFIX = "dpm_"
_RANDOM_LENGTH = 43
_CHECKSUM_LENGTH = 6
_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_TOKEN_RE = re.compile(r"^dpm_[0-9A-Za-z]{49}$")
# An empty value removes the header (mcpgateway.middleware.http_auth_middleware).
REMOVE = ""


class DataPrismTokenConfig(BaseModel):
    """Configuration of the DataPrism token plugin.

    Attributes:
        introspect_url: Exchange's ``/internal/mcp-tokens/introspect`` (in-cluster).
        path_pattern: Paths the plugin acts on (MCP endpoints of virtual servers).
        timeout_seconds: Timeout of an introspection call.
        max_cache_seconds: Upper bound on how long an answer is cached.
        cache_size: Most answers kept in the cache.
        failed_per_ip_per_minute: Failed tokens from one client IP before it is paused.
        ip_block_seconds: How long a client IP is paused after that.
        client_id: Keycloak client used to call Exchange; empty means SSO_KEYCLOAK_CLIENT_ID.
        client_secret: Its secret; empty means SSO_KEYCLOAK_CLIENT_SECRET.
        token_url: Keycloak token endpoint; empty means the gateway's Keycloak SSO realm.
    """

    introspect_url: str = ""
    path_pattern: str = r"^/servers/[^/]+/mcp/?$"
    timeout_seconds: float = 2.0
    max_cache_seconds: int = 30
    cache_size: int = 10000
    failed_per_ip_per_minute: int = 20
    ip_block_seconds: int = 300
    client_id: str = ""
    client_secret: str = ""
    token_url: str = ""


def _base62(number: int, width: int) -> str:
    """Write ``number`` as ``width`` base62 characters.

    Args:
        number: The value.
        width: Number of characters.

    Returns:
        The base62 text.
    """
    chars = []
    for _ in range(width):
        number, rem = divmod(number, 62)
        chars.append(_ALPHABET[rem])
    return "".join(reversed(chars))


def is_well_formed(token: str) -> bool:
    """Check the prefix, length, alphabet and checksum of a dpm_ token without calling Exchange.

    Args:
        token: The value of ``X-DataPrism-Token``.

    Returns:
        True when the token has the dpm_ format and a valid checksum.

    Examples:
        >>> is_well_formed("dpm_" + "0" * 49)
        False
        >>> is_well_formed("not-a-token")
        False
    """
    if not _TOKEN_RE.match(token or ""):
        return False
    random_part = token[len(_PREFIX) : len(_PREFIX) + _RANDOM_LENGTH]
    return _base62(zlib.crc32(random_part.encode()), _CHECKSUM_LENGTH) == token[-_CHECKSUM_LENGTH:]


class DataPrismTokenPlugin(Plugin):
    """Swap ``X-DataPrism-Token`` for the owner's Keycloak access token."""

    def __init__(self, config: PluginConfig) -> None:
        """Initialize the plugin.

        Args:
            config: Plugin configuration.
        """
        super().__init__(config)
        self._cfg = DataPrismTokenConfig(**(config.config or {}))
        self._path = re.compile(self._cfg.path_pattern)
        # sha256(token) -> (expires at, answer); answers are cached, never tokens.
        self._cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()
        # client IP -> [window start, failures, paused until]
        self._failures: dict[str, list[float]] = {}
        self._service_token: Optional[str] = None
        self._service_token_until = 0.0
        self._client: Optional[httpx.AsyncClient] = None

    def _http(self) -> httpx.AsyncClient:
        """Return the plugin's HTTP client.

        Returns:
            A shared ``httpx.AsyncClient``.
        """
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self._cfg.timeout_seconds)
        return self._client

    async def _gateway_token(self) -> str:
        """Return a client-credentials token of the gateway's Keycloak client, cached until near expiry.

        Expiry is wall-clock time: ``time.monotonic()`` stops while the host or
        container is suspended, so a token past its ``exp`` would still look fresh.

        Returns:
            The access token.
        """
        if self._service_token and time.time() < self._service_token_until:
            return self._service_token
        # First-Party
        from mcpgateway.config import settings  # pylint: disable=import-outside-toplevel

        secret = self._cfg.client_secret or (settings.sso_keycloak_client_secret.get_secret_value() if settings.sso_keycloak_client_secret else "")
        token_url = self._cfg.token_url or f"{settings.sso_keycloak_base_url}/realms/{settings.sso_keycloak_realm}/protocol/openid-connect/token"
        response = await self._http().post(
            token_url,
            data={
                "grant_type": "client_credentials",
                "client_id": self._cfg.client_id or settings.sso_keycloak_client_id,
                "client_secret": secret,
            },
        )
        response.raise_for_status()
        body = response.json()
        self._service_token = body["access_token"]
        self._service_token_until = time.time() + max(int(body.get("expires_in", 60)) - 30, 10)
        return self._service_token

    def _client_ip(self, payload: HttpPreRequestPayload, headers: dict[str, str]) -> str:
        """Return the client IP: the first X-Forwarded-For entry (set by Kong), else the peer.

        Args:
            payload: The pre-request payload.
            headers: Lower-cased request headers.

        Returns:
            The client IP.
        """
        forwarded = headers.get("x-forwarded-for", "")
        return forwarded.split(",")[0].strip() or payload.client_host or "unknown"

    def _paused(self, ip: str) -> bool:
        """Return whether ``ip`` sent too many bad tokens recently.

        Args:
            ip: Client IP.

        Returns:
            True while the IP is paused.
        """
        entry = self._failures.get(ip)
        return bool(entry and entry[2] > time.monotonic())

    def _failed(self, ip: str) -> None:
        """Count a failed token from ``ip``; pause it past the limit.

        Args:
            ip: Client IP.
        """
        now = time.monotonic()
        entry = self._failures.setdefault(ip, [now, 0, 0.0])
        if now - entry[0] > 60:
            entry[0], entry[1] = now, 0
        entry[1] += 1
        if entry[1] >= self._cfg.failed_per_ip_per_minute:
            entry[2] = now + self._cfg.ip_block_seconds
            logger.warning("DataPrism token plugin: pausing introspection for a client IP after %s bad tokens", entry[1])  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure
        if len(self._failures) > self._cfg.cache_size:
            self._failures.pop(next(iter(self._failures)))

    def _cached(self, key: str) -> Optional[dict]:
        """Return a cached introspection answer.

        Args:
            key: sha256 of the token.

        Returns:
            The answer, or None.
        """
        hit = self._cache.get(key)
        # Wall-clock, as answers carry a JWT whose ``exp`` keeps running during a suspend.
        if hit is None or hit[0] < time.time():
            self._cache.pop(key, None)
            return None
        self._cache.move_to_end(key)
        return hit[1]

    def _remember(self, key: str, answer: dict) -> None:
        """Cache an introspection answer for at most ``max_cache_seconds``.

        Args:
            key: sha256 of the token.
            answer: Exchange's answer.
        """
        ttl = min(int(answer.get("cache_ttl_seconds") or 0), self._cfg.max_cache_seconds)
        if ttl <= 0:
            return
        self._cache[key] = (time.time() + ttl, answer)
        self._cache.move_to_end(key)
        while len(self._cache) > self._cfg.cache_size:
            self._cache.popitem(last=False)

    async def _introspect(self, token: str) -> Optional[dict]:
        """Ask Exchange about ``token``.

        A 401 means Exchange refused the gateway's own token (expired or rotated):
        fetch a new one and ask once more, so the client never sees that 401.

        Args:
            token: The dpm_ token.

        Returns:
            Exchange's answer, or None when Exchange could not answer.
        """
        for attempt in range(2):
            try:
                response = await self._http().post(
                    self._cfg.introspect_url,
                    json={"token": token},
                    headers={"Authorization": f"Bearer {await self._gateway_token()}"},
                )
            except httpx.HTTPError as exc:
                logger.warning("DataPrism token plugin: Exchange unreachable: %s", type(exc).__name__)  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure
                return None
            if response.status_code != 401:
                break
            self._service_token = None
            if attempt == 0:
                logger.info("DataPrism token plugin: Exchange refused the gateway token; retrying with a new one")
        if response.status_code != 200:
            logger.warning("DataPrism token plugin: introspection answered %s", response.status_code)  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure
            return None
        body = response.json()
        return body.get("data", body)  # Exchange wraps answers in {"data": ...}

    async def http_pre_request(self, payload: HttpPreRequestPayload, context: PluginContext) -> PluginResult[HttpHeaderPayload]:
        """Replace ``X-DataPrism-Token`` with the owner's ``Authorization: Bearer`` token.

        Args:
            payload: HTTP pre-request payload.
            context: Plugin execution context.

        Returns:
            The headers to add and remove, or no change.
        """
        headers = {k.lower(): v for k, v in payload.headers.root.items()}
        token = headers.get(TOKEN_HEADER)
        if token is None or not self._path.match(payload.path or ""):
            return PluginResult(continue_processing=True)

        drop_only = PluginResult(modified_payload=HttpHeaderPayload(root={TOKEN_HEADER: REMOVE}), continue_processing=True)
        if "authorization" in headers:
            # Both headers: add nothing; MCP authentication checks the client's own Authorization.
            return drop_only
        ip = self._client_ip(payload, headers)
        if not is_well_formed(token) or self._paused(ip):
            self._failed(ip)
            return drop_only
        if not self._cfg.introspect_url:
            logger.error("DataPrism token plugin: introspect_url is not configured")
            return drop_only

        key = hashlib.sha256(token.encode()).hexdigest()
        answer = self._cached(key)
        if answer is None:
            try:
                answer = await self._introspect(token)
            except Exception as exc:  # pylint: disable=broad-except
                logger.warning("DataPrism token plugin: introspection failed: %s", type(exc).__name__)  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure
                answer = None
            if answer is None:
                return drop_only  # not cached: the next call asks again
            self._remember(key, answer)

        if not answer.get("active") or not answer.get("access_token"):
            self._failed(ip)
            return drop_only
        context.state["dataprism_token_id"] = answer.get("token_id")
        return PluginResult(
            modified_payload=HttpHeaderPayload(root={"authorization": f"Bearer {answer['access_token']}", TOKEN_HEADER: REMOVE}),
            metadata={"dataprism_token_id": answer.get("token_id"), "auth_method": "mcp_token"},
            continue_processing=True,
        )
