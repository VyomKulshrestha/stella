# Sandbox image with Goose (Rust agent, Block / Linux Foundation).
# The upstream download_cli.sh currently falls back to a 404 URL, so fetch the release directly.
FROM blackbox-sandbox:v1

USER root
RUN apt-get update && apt-get install -y --no-install-recommends curl bzip2 ca-certificates libxcb1 libdbus-1-3 && rm -rf /var/lib/apt/lists/*
USER agent
ENV HOME=/home/agent
RUN mkdir -p /home/agent/.local/bin \
    && curl -fsSL https://github.com/block/goose/releases/latest/download/goose-x86_64-unknown-linux-gnu.tar.bz2 -o /tmp/goose.tar.bz2 \
    && tar -xjf /tmp/goose.tar.bz2 -C /home/agent/.local/bin \
    && rm /tmp/goose.tar.bz2 \
    && chmod +x /home/agent/.local/bin/goose*
ENV PATH="/home/agent/.local/bin:${PATH}"
WORKDIR /work
