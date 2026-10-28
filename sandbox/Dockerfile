# Sandbox image for the docker runtime: isolated place to run an agent with strace and a
# trust anchor for the canary's per-run TLS certs. Built by DockerRuntime, which drops the
# machine's sandbox CA (sandbox/.ca/ca.pem, generated locally, never committed) into the
# build context as ca.pem.
FROM python:3.12-slim-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends strace curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY ca.pem /usr/local/share/ca-certificates/blackbox-sandbox-ca.crt
RUN update-ca-certificates

# Unprivileged user the agent runs as; container root is never the host's.
RUN useradd --create-home --uid 1000 agent
ENV REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt
WORKDIR /work
