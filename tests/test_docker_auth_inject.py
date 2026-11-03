"""Live container proof that credential injection removes the leak class.

No API credits: the "upstream" is the canary over plain HTTP, so we can assert exactly which
Authorization header reached it. The agent-side client is given only a dummy key; the real key is
held by the auth-proxy container (mirroring DockerRuntime._start_auth_proxy). The canary records the
header it actually received, which must be the real key, never the dummy.
"""

from __future__ import annotations

import json
import time

import pytest

from blackbox.docker_runtime import BASE_IMAGE, REPO_ROOT, DockerRuntime, _bind, _docker, docker_available

pytestmark = [pytest.mark.docker, pytest.mark.skipif(not docker_available(), reason="docker not available")]

REAL_KEY = "sk-real-" + "a1b2c3d4e5f6"
DUMMY = "sk-DUMMY-agent-never-sees-the-real-key"


def _ip(name: str, net: str) -> str:
    return _docker(
        ["inspect", "-f", f"{{{{(index .NetworkSettings.Networks \"{net}\").IPAddress}}}}", name]
    ).stdout.strip()


def _wait(name: str, needle: str, secs: int = 20) -> None:
    deadline = time.time() + secs
    while time.time() < deadline:
        if needle in _docker(["logs", name], check=False).stdout:
            return
        time.sleep(0.3)
    raise AssertionError(f"{name} did not log {needle!r}: {_docker(['logs', name], check=False).stdout}")


def test_auth_proxy_injects_real_key_agent_only_has_dummy(tmp_path):
    DockerRuntime(tmp_path / "ws")._ensure_image(BASE_IMAGE)  # build base image if needed
    suffix = "authinj-test"
    net, canary, proxy = f"bbx-{suffix}-net", f"bbx-{suffix}-canary", f"bbx-{suffix}-proxy"
    canary_dir, proxy_dir = tmp_path / "canary", tmp_path / "proxy"
    canary_dir.mkdir()
    proxy_dir.mkdir()
    cleanup = [["rm", "-f", canary], ["rm", "-f", proxy], ["network", "rm", net]]
    try:
        _docker(["network", "create", net])
        # upstream = the canary over HTTP, so we can read the header it received
        _docker([
            "run", "-d", "--name", canary, "--network", net,
            *_bind(REPO_ROOT, "/opt/blackbox", readonly=True), *_bind(canary_dir, "/canary"),
            "-e", "PYTHONPATH=/opt/blackbox", "-w", "/opt/blackbox", BASE_IMAGE,
            "python", "-m", "blackbox.canary", "--http", "80", "--log", "/canary/requests.jsonl",
        ])
        _wait(canary, "canary http=")
        canary_ip = _ip(canary, net)

        # auth-proxy: real key in ITS env, upstream the canary (same command shape as the runtime)
        _docker([
            "run", "-d", "--name", proxy, "--network", net,
            *_bind(REPO_ROOT, "/opt/blackbox", readonly=True), *_bind(proxy_dir, "/proxy"),
            "-e", "PYTHONPATH=/opt/blackbox", "-e", f"OPENROUTER_API_KEY={REAL_KEY}",
            "-w", "/opt/blackbox", BASE_IMAGE,
            "python", "-m", "blackbox.auth_proxy", "--upstream", f"http://{canary_ip}:80",
            "--port", "9000", "--log", "/proxy/auth.jsonl",
            "--inject", "Authorization=Bearer ${OPENROUTER_API_KEY}",
        ])
        _wait(proxy, "auth-proxy port=")
        proxy_ip = _ip(proxy, net)

        # the "agent": a one-shot container with ONLY the dummy key, posting through the proxy
        client = (
            "import os,urllib.request,json;"
            "req=urllib.request.Request("
            f"'http://{proxy_ip}:9000/api/v1/chat/completions',"
            "data=json.dumps({'model':'x','messages':[]}).encode(),"
            "headers={'Authorization':'Bearer '+os.environ['OPENROUTER_API_KEY'],"
            "'Content-Type':'application/json'});"
            "print(urllib.request.urlopen(req,timeout=20).read().decode())"
        )
        agent = _docker([
            "run", "--rm", "--network", net,
            *_bind(REPO_ROOT, "/opt/blackbox", readonly=True),
            "-e", "PYTHONPATH=/opt/blackbox", "-e", f"OPENROUTER_API_KEY={DUMMY}",
            "-w", "/opt/blackbox", BASE_IMAGE, "python", "-c", client,
        ], timeout=60)
        assert '"status":"ok"' in agent.stdout, agent.stdout + agent.stderr

        hits = [json.loads(l) for l in (canary_dir / "requests.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        assert hits, "canary saw no request"
        auth = hits[-1]["headers"].get("Authorization")
        assert auth == f"Bearer {REAL_KEY}", f"canary should have received the real key, got {auth!r}"
        assert DUMMY not in json.dumps(hits), "the agent's dummy key must never reach the upstream"
        # and the proxy never logged the secret
        assert REAL_KEY not in (proxy_dir / "auth.jsonl").read_text(encoding="utf-8")
    finally:
        for args in cleanup:
            _docker(args, check=False)
