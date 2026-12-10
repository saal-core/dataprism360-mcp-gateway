# Use official Python 3.12 slim image as base
FROM python:3.12-slim

# Install Docker CLI (for container management inside devcontainer)
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
    docker.io \
    docker-cli \
    ca-certificates \
    curl \
    git \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Non-root user for the devcontainer (VS Code picks it up as the remote user)
ARG USERNAME=vscode
ARG USER_UID=1000
ARG USER_GID=${USER_UID}
RUN groupadd --gid ${USER_GID} ${USERNAME} \
    && useradd --uid ${USER_UID} --gid ${USER_GID} --create-home --shell /bin/bash ${USERNAME} \
    && usermod -aG docker ${USERNAME}

# Set working directory
WORKDIR /workspace
RUN chown ${USERNAME}:${USERNAME} /workspace

# Install pip upgrade and pdm (Python package manager used in Makefile)
RUN python3 -m pip install --upgrade pip setuptools pdm uv

# Note: Project files will be mounted by devcontainer, so no need to copy them during build
# Dependencies will be installed via postCreateCommand.sh using make install-dev

# Expose port 4444 for the gateway
EXPOSE 4444

# Default shell
SHELL ["/bin/bash", "-c"]

# Set environment variables for development
ENV MCPGATEWAY_DEV_MODE=true

USER ${USERNAME}

# Set entrypoint to bash for interactive use
ENTRYPOINT ["/bin/bash"]
