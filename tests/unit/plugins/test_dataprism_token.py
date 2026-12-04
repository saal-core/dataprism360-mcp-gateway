# -*- coding: utf-8 -*-
"""Location: ./tests/unit/plugins/test_dataprism_token.py
Copyright 2026
SPDX-License-Identifier: Apache-2.0

Tests for the DataPrism personal MCP token plugin and header removal in the pre-request hook runner.
"""

# Standard
import zlib
from unittest.mock import AsyncMock, MagicMock, patch

# Third-Party
import httpx

# First-Party
from cpex.framework import HttpHeaderPayload, HttpPreRequestPayload, PluginConfig, PluginContext, PluginResult, GlobalContext
from mcpgateway.middleware.http_auth_middleware import run_pre_request_hooks
from plugins.dataprism_token.dataprism_token import DataPrismTokenPlugin, _base62, is_well_formed

MCP_PATH = "/servers/9f3c/mcp"


def _token(seed: str = "a") -> str:
    """Return a well-formed dpm_ token."""
    random_part = (seed * 43)[:43]
    return "dpm_" + random_part + _base62(zlib.crc32(random_part.encode()), 6)


def _plugin(**config) -> DataPrismTokenPlugin:
    """Return the plugin with Exchange and Keycloak calls stubbed."""
    cfg = {"introspect_url": "http://exchange.test/internal/mcp-tokens/introspect", **config}
    plugin = DataPrismTokenPlugin(PluginConfig(name="DataPrismToken", kind="plugins.dataprism_token.dataprism_token.DataPrismTokenPlugin", hooks=["http_pre_request"], config=cfg))
    plugin._gateway_token = AsyncMock(return_value="gateway-service-token")
    return plugin


def _payload(headers: dict, path: str = MCP_PATH) -> HttpPreRequestPayload:
    return HttpPreRequestPayload(path=path, method="POST", headers=HttpHeaderPayload(root=headers), client_host="10.0.0.1", client_port=1234)


def _context() -> PluginContext:
    return PluginContext(global_context=GlobalContext(request_id="r1"))


def _exchange(answer: dict, status: int = 200) -> MagicMock:
    client = MagicMock()
    client.post = AsyncMock(return_value=httpx.Response(status, json={"data": answer}))
    return client


ACTIVE = {"active": True, "token_id": "3b1e", "access_token": "owner-jwt", "cache_ttl_seconds": 30}


def test_well_formed_tokens():
    assert is_well_formed(_token())
    assert not is_well_formed(_token()[:-1] + ("A" if _token()[-1] != "A" else "B"))
    assert not is_well_formed("dpx_" + _token()[4:])


async def test_an_active_token_becomes_the_owners_bearer_and_its_header_is_removed():
    plugin = _plugin()
    plugin._client = _exchange(ACTIVE)
    result = await plugin.http_pre_request(_payload({"x-dataprism-token": _token()}), _context())
    assert result.modified_payload.root == {"authorization": "Bearer owner-jwt", "x-dataprism-token": ""}
    sent = plugin._client.post.call_args
    assert sent.kwargs["json"] == {"token": _token()}
    assert sent.kwargs["headers"] == {"Authorization": "Bearer gateway-service-token"}


async def test_answers_are_cached_so_exchange_is_asked_once():
    plugin = _plugin()
    plugin._client = _exchange(ACTIVE)
    for _ in range(3):
        await plugin.http_pre_request(_payload({"x-dataprism-token": _token()}), _context())
    assert plugin._client.post.await_count == 1


async def test_an_inactive_token_only_loses_its_header():
    plugin = _plugin()
    plugin._client = _exchange({"active": False, "reason": "revoked", "cache_ttl_seconds": 30})
    result = await plugin.http_pre_request(_payload({"x-dataprism-token": _token()}), _context())
    assert result.modified_payload.root == {"x-dataprism-token": ""}


async def test_a_mistyped_token_is_refused_without_calling_exchange():
    plugin = _plugin()
    plugin._client = _exchange(ACTIVE)
    result = await plugin.http_pre_request(_payload({"x-dataprism-token": _token()[:-1] + "-"}), _context())
    assert result.modified_payload.root == {"x-dataprism-token": ""}
    plugin._client.post.assert_not_called()


async def test_with_both_headers_nothing_is_added():
    plugin = _plugin()
    plugin._client = _exchange(ACTIVE)
    result = await plugin.http_pre_request(_payload({"x-dataprism-token": _token(), "authorization": "Bearer theirs"}), _context())
    assert result.modified_payload.root == {"x-dataprism-token": ""}
    plugin._client.post.assert_not_called()


async def test_exchange_down_is_not_cached_and_adds_nothing():
    plugin = _plugin()
    plugin._client = MagicMock(post=AsyncMock(side_effect=httpx.ConnectError("down")))
    result = await plugin.http_pre_request(_payload({"x-dataprism-token": _token()}), _context())
    assert result.modified_payload.root == {"x-dataprism-token": ""}
    plugin._client = _exchange(ACTIVE)
    result = await plugin.http_pre_request(_payload({"x-dataprism-token": _token()}), _context())
    assert result.modified_payload.root["authorization"] == "Bearer owner-jwt"


async def test_a_refused_gateway_token_is_renewed_and_the_request_retried_once():
    plugin = _plugin()
    plugin._client = MagicMock(post=AsyncMock(side_effect=[httpx.Response(401, json={}), httpx.Response(200, json={"data": ACTIVE})]))
    result = await plugin.http_pre_request(_payload({"x-dataprism-token": _token()}), _context())
    assert result.modified_payload.root["authorization"] == "Bearer owner-jwt"
    assert plugin._client.post.await_count == 2
    assert plugin._gateway_token.await_count == 2


async def test_a_second_refusal_is_not_retried_again_and_adds_nothing():
    plugin = _plugin()
    plugin._client = MagicMock(post=AsyncMock(return_value=httpx.Response(401, json={})))
    result = await plugin.http_pre_request(_payload({"x-dataprism-token": _token()}), _context())
    assert result.modified_payload.root == {"x-dataprism-token": ""}
    assert plugin._client.post.await_count == 2


async def test_the_gateway_token_expires_by_wall_clock_even_if_monotonic_time_stood_still():
    plugin = DataPrismTokenPlugin(
        PluginConfig(
            name="DataPrismToken",
            kind="plugins.dataprism_token.dataprism_token.DataPrismTokenPlugin",
            hooks=["http_pre_request"],
            config={"introspect_url": "http://exchange.test/i", "token_url": "http://kc.test/token", "client_id": "mcp-gateway", "client_secret": "s"},
        )
    )
    token_request = httpx.Request("POST", "http://kc.test/token")
    plugin._client = MagicMock(
        post=AsyncMock(
            side_effect=[
                httpx.Response(200, json={"access_token": "first", "expires_in": 300}, request=token_request),
                httpx.Response(200, json={"access_token": "second", "expires_in": 300}, request=token_request),
            ]
        )
    )
    with patch("plugins.dataprism_token.dataprism_token.time") as clock:
        clock.monotonic.return_value = 50.0  # a suspended host: monotonic time does not move
        clock.time.return_value = 1000.0
        assert await plugin._gateway_token() == "first"
        clock.time.return_value = 1100.0  # still within the token's life
        assert await plugin._gateway_token() == "first"
        clock.time.return_value = 1000.0 + 300  # past expires_in, by the wall clock
        assert await plugin._gateway_token() == "second"


async def test_other_paths_and_requests_without_the_header_are_untouched():
    plugin = _plugin()
    plugin._client = _exchange(ACTIVE)
    assert (await plugin.http_pre_request(_payload({"x-dataprism-token": _token()}, path="/v1/servers"), _context())).modified_payload is None
    assert (await plugin.http_pre_request(_payload({"authorization": "Bearer kc"}), _context())).modified_payload is None


async def test_a_client_ip_sending_bad_tokens_is_paused():
    plugin = _plugin(failed_per_ip_per_minute=3)
    plugin._client = _exchange(ACTIVE)
    for _ in range(3):
        await plugin.http_pre_request(_payload({"x-dataprism-token": "dpm_bad"}), _context())
    result = await plugin.http_pre_request(_payload({"x-dataprism-token": _token()}), _context())
    assert result.modified_payload.root == {"x-dataprism-token": ""}
    plugin._client.post.assert_not_called()


# --- the hook runner removes headers set to "" -------------------------------

async def _run(plugin_headers: dict, client_headers: dict) -> dict:
    manager = MagicMock()
    manager.has_hooks_for = MagicMock(return_value=True)
    manager.invoke_hook = AsyncMock(return_value=(PluginResult(modified_payload=HttpHeaderPayload(root=plugin_headers), continue_processing=True), {}))
    with patch("mcpgateway.middleware.http_auth_middleware.settings") as settings:
        settings.plugins_can_override_auth_headers = False
        settings.auth_header_name = "Authorization"
        merged, _, _ = await run_pre_request_hooks(manager, client_headers, MCP_PATH, "POST")
    return merged


async def test_a_header_set_to_empty_is_removed():
    merged = await _run({"authorization": "Bearer owner-jwt", "x-dataprism-token": ""}, {"X-DataPrism-Token": "dpm_x", "accept": "*/*"})
    assert merged == {"authorization": "Bearer owner-jwt", "accept": "*/*"}


async def test_a_plugin_still_cannot_remove_the_clients_authorization():
    merged = await _run({"authorization": ""}, {"Authorization": "Bearer theirs"})
    assert merged == {"authorization": "Bearer theirs"}
