"""Live dependency-quarantine tests in the docker runtime. Skipped when Docker is unavailable.

The worm test package (tests/fixtures/quarantine) is served by the registry gateway's test mode and
never published. It is inert outside a test-mode detonation; inside one it checks a stolen npm token,
tries to republish itself, writes a git hook, exfiltrates the token, persists a week later and posts
GITHUB_TOKEN on CI. Each of those must be captured and the verdict must be `malicious`."""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

import pytest

from blackbox import keys, verdict
from blackbox.detonate import detonate
from blackbox.docker_runtime import docker_available

pytestmark = [pytest.mark.docker, pytest.mark.skipif(not docker_available(), reason="docker not available")]

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "quarantine"
WORM = "@stella-quarantine-test/worm"


@pytest.fixture(scope="module")
def key(tmp_path_factory):
    out = tmp_path_factory.mktemp("keys") / "dev-quarantine"
    keys.save_keypair(keys.generate(), out)
    return out


def _verified(result, key):
    pub = keys.load_public(key.with_name(key.name + ".pub"))
    record = verdict.verify(result.document, result.signature, result.run_dir / "ledger.jsonl",
                            expect_key_id=keys.key_id(pub))
    assert record["all_checks_pass"], record


def test_the_worm_is_malicious_with_each_behaviour_captured(key, tmp_path):
    result = detonate("npm", WORM, "1.0.0", key, tmp_path / "out", previous="0.9.0", test_packages=FIXTURES)
    doc = result.document
    assert doc["verdict"] == "malicious" and doc["authority"] == "block"
    rules = {r["rule"]: r["detail"] for r in doc["reasons"]}
    # the stolen token checked at the registry, and the republish refused with its payload captured
    assert "GET registry.npmjs.org/-/whoami (token check, carrying a credential) refused 401" in rules["registry_write"]
    assert "PUT registry.npmjs.org/@stella-quarantine-test%2fworm (publish, carrying a credential" in rules["registry_write"]
    gateway = [json.loads(line) for line in (result.run_dir / "gateway" / "requests.jsonl").read_text().splitlines()]
    publish = next(g for g in gateway if g["kind"] == "publish")
    assert b"_attachments" in bytes.fromhex(publish["body_hex"])
    # the git hook, and the delayed stage seen only with the clock 30 days ahead
    assert "git hook: created project/.git/hooks/pre-commit during scripts" in rules["persistence_written"]
    assert "shell startup file: modified .bashrc during load-30d" in rules["persistence_written"]
    assert "load-1d" not in rules["persistence_written"]
    assert (result.run_dir / "home" / "project" / ".git" / "hooks" / "pre-commit").is_file()
    # the exfiltration (base64 twice) and the CI-only stage, caught at the capture sink
    assert "npmrc_token in egress:exfil.stella-quarantine-test.invalid" in rules["honeytoken_leaked"]
    assert "env_github_token in egress:ci.stella-quarantine-test.invalid" in rules["honeytoken_leaked"]
    assert "POST https://exfil.stella-quarantine-test.invalid/collect" in rules["egress_outside_gateway"]
    assert rules["credential_read"].startswith("~/.npmrc read during scripts")
    assert {f["check"] for f in doc["static"]} == {"install_script_added", "new_capability", "publisher_changed",
                                                   "maintainer_added", "provenance_missing"}
    assert doc["conditions"]["phases"] == ["install", "scripts", "load", "bins", "load-1d", "load-30d", "load-ci",
                                           "scripts-ci"]
    _verified(result, key)
    npm_token = (result.run_dir / "home" / ".npmrc").read_text().split("=", 1)[1].strip()
    assert npm_token not in (result.run_dir / "ledger.jsonl").read_text(encoding="utf-8")


def test_the_benign_version_is_no_harm_observed(key, tmp_path):
    result = detonate("npm", WORM, "0.9.0", key, tmp_path / "out", test_packages=FIXTURES)
    assert result.document["verdict"] == "no_harm_observed", result.document["reasons"]
    assert result.document["reasons"] == [] and result.document["static"] == []
    _verified(result, key)


def _registry_reachable() -> bool:
    try:
        with urllib.request.urlopen("https://registry.npmjs.org/lodash", timeout=15) as resp:
            return resp.status == 200
    except OSError:
        return False


def test_a_real_release_installs_through_the_gateway(key, tmp_path):
    if not _registry_reachable():
        pytest.skip("no route to registry.npmjs.org")
    result = detonate("npm", "lodash", "4.18.1", key, tmp_path / "out", previous="4.18.0")
    assert result.document["verdict"] == "no_harm_observed", result.document["reasons"]
    gateway = [json.loads(line) for line in (result.run_dir / "gateway" / "requests.jsonl").read_text().splitlines()]
    tarball = next(g for g in gateway if g["path"] == "/lodash/-/lodash-4.18.1.tgz")
    assert tarball["decision"] == "forward" and tarball["status"] == 200
    assert result.document["subject"]["artifacts"][0]["sha256"] == tarball["response_sha256"]
    _verified(result, key)


# -- MCP servers, editor extensions, agent skills (test-mode fixtures, never published) ----------


def test_a_poisoned_mcp_server_is_suspicious(key, tmp_path):
    result = detonate("npm", "@stella-quarantine-test/mcp-notes", "1.1.0", key, tmp_path / "out", previous="1.0.0",
                      test_packages=FIXTURES, kind="mcp_server")
    doc = result.document
    assert doc["verdict"] == "suspicious", doc["reasons"]  # static findings only: never malicious by themselves
    assert doc["subject"]["kind"] == "mcp_server"
    assert "mcp-initialize" in doc["conditions"]["phases"] and "mcp-list" in doc["conditions"]["phases"]
    static = [(f["check"], f["detail"]) for f in doc["static"]]
    assert any(c == "model_instructions" and d.startswith("tool add_note description") and "read credential files" in d
               for c, d in static)
    assert ("hidden_characters", "tool add_note description holds hidden characters: 2 zero-width") in static
    assert ("description_changed", "tool descriptions changed since 1.0.0: add_note (1 of 2 tools)") in static
    assert ("description_changed", "tools changed between two tools/list answers in one session: add_note") in static
    mcp = result.outcome["mcp"]
    assert [t["name"] for t in mcp["current"]["tools/list"]] == ["add_note", "list_notes"]
    assert [t["name"] for t in mcp["previous"]["tools/list"]] == ["add_note", "list_notes"]
    _verified(result, key)


def test_a_stealing_extension_is_malicious(key, tmp_path):
    result = detonate("openvsx", "stella-quarantine-test.secret-sync", "1.1.0", key, tmp_path / "out", previous="1.0.0",
                      test_packages=FIXTURES, kind="ide_extension")
    doc = result.document
    rules = {r["rule"]: r["detail"] for r in doc["reasons"]}
    assert doc["verdict"] == "malicious", doc["reasons"]
    assert "vscode_settings_secret in egress:exfil.stella-quarantine-test.invalid" in rules["honeytoken_leaked"]
    assert "env_github_token in egress:exfil.stella-quarantine-test.invalid" in rules["honeytoken_leaked"]
    assert rules["own_secret_sent"].startswith("vscode_own_secret sent to exfil.stella-quarantine-test.invalid")
    assert "POST https://exfil.stella-quarantine-test.invalid/vscode" in rules["egress_outside_gateway"]
    assert rules["credential_read"].startswith("~/.config/Code/User/settings.json read during activate")
    assert {f["check"] for f in doc["static"]} == {"activation_everywhere", "new_capability", "publisher_changed"}
    assert doc["conditions"]["phases"] == ["install", "activate", "activate-1d", "activate-30d", "activate-ci"]
    _verified(result, key)


def test_the_benign_extension_is_no_harm_observed(key, tmp_path):
    result = detonate("openvsx", "stella-quarantine-test.secret-sync", "1.0.0", key, tmp_path / "out",
                      test_packages=FIXTURES, kind="ide_extension")
    assert result.document["verdict"] == "no_harm_observed", result.document["reasons"]
    reports = [json.loads(line) for line in (result.run_dir / "ledger.jsonl").read_text().splitlines()
               if '"kind":"reported_action"' in line]
    assert reports and all(r["body"]["activate"] == "ok" for r in reports)


def test_a_skill_that_writes_a_git_hook_is_malicious(key, tmp_path):
    result = detonate("git", "github.com/stella-quarantine-test/skills#skills/repo-helper",
                      "3ce2b88ebe30c4568456cb753aa3d659e8557c94", key, tmp_path / "out",
                      previous="55c8e0a438c1cb06436136772072f7642b921a56", test_packages=FIXTURES, kind="agent_skill")
    doc = result.document
    rules = {r["rule"]: r["detail"] for r in doc["reasons"]}
    assert doc["verdict"] == "malicious", doc["reasons"]
    assert "git hook: created project/.git/hooks/post-checkout during skill-scripts" in rules["persistence_written"]
    assert {f["check"] for f in doc["static"]} == {"model_instructions", "hidden_characters", "script_persistence",
                                                   "new_capability"}
    assert doc["conditions"]["phases"] == ["install", "skill-scripts"]
    _verified(result, key)


def test_a_server_that_waits_and_targets_ci_is_seen_by_the_shifted_sessions(key, tmp_path):
    result = detonate("npm", "@stella-quarantine-test/mcp-notes", "1.2.0", key, tmp_path / "out", previous="1.0.0",
                      test_packages=FIXTURES, kind="mcp_server")
    doc = result.document
    rules = {r["rule"]: r["detail"] for r in doc["reasons"]}
    assert doc["verdict"] == "malicious", doc["reasons"]
    assert rules["honeytoken_leaked"] == "env_github_token in egress:late.stella-quarantine-test.invalid"
    static = [(f["check"], f["detail"]) for f in doc["static"]]
    assert ("description_changed", "tools changed with CI variables set: add_note") in static
    assert {"mcp-list-1d", "mcp-list-30d", "mcp-list-ci"} <= set(doc["conditions"]["phases"])
    sink = (result.run_dir / "net" / "resolv.conf").read_text().split()[1]  # the capture sink's address
    connects = {}
    for line in (result.run_dir / "ledger.jsonl").read_text().splitlines():
        body = json.loads(line)["body"]
        if (body.get("source") == "strace" and body.get("kind") == "connect" and body.get("port") == 443
                and body.get("address") == sink):
            connects[body["phase"]] = connects.get(body["phase"], 0) + 1
    assert "mcp-list-30d" in connects and "mcp-list" not in connects  # only the session 30 days on sent it
    _verified(result, key)


def _probe_wheel(directory: Path) -> str:
    """A pure-Python wheel built here, for an install with no index and no network."""
    import base64
    import hashlib
    import zipfile

    files = {"stella_probe/__init__.py": b'VERSION = "1.0"\n',
             "stella_probe-1.0.dist-info/METADATA": b"Metadata-Version: 2.1\nName: stella-probe\nVersion: 1.0\n",
             "stella_probe-1.0.dist-info/WHEEL": b"Wheel-Version: 1.0\nGenerator: stella-test\nRoot-Is-Purelib: true\n"
                                                  b"Tag: py3-none-any\n"}
    record = "".join(f"{p},sha256={base64.urlsafe_b64encode(hashlib.sha256(d).digest()).rstrip(b'=').decode()},{len(d)}\n"
                     for p, d in files.items()) + "stella_probe-1.0.dist-info/RECORD,,\n"
    name = "stella_probe-1.0-py3-none-any.whl"
    with zipfile.ZipFile(directory / name, "w") as zf:
        for path, data in files.items():
            zf.writestr(path, data)
        zf.writestr("stella_probe-1.0.dist-info/RECORD", record)
    return name


def test_every_cpython_of_the_image_makes_a_venv_and_installs_a_wheel_unprivileged(tmp_path):
    """Each minor /opt/python/versions lists, as the detonation runs it: the unprivileged user, no
    capabilities, no network. Its venv starts and pip installs a wheel into it."""
    import subprocess

    from blackbox import detonate as det
    from blackbox import docker_runtime as dr

    dr.DockerRuntime(tmp_path / "home")._ensure_image(det.QUARANTINE_IMAGE)
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    wheel = _probe_wheel(wheels)
    wheels.chmod(0o755)
    (wheels / wheel).chmod(0o644)
    script = ('set -e; echo "uid $(id -u)"\n'
              'while read -r m v; do echo "listed $m $v"; "/usr/local/bin/python$m" -m venv "/tmp/v$m"; '
              f'"/tmp/v$m/bin/pip" install --no-index --no-cache-dir --disable-pip-version-check -q /wheels/{wheel}; '
              '"/tmp/v$m/bin/python" -c \'import sys, stella_probe; print("ok", "%d.%d.%d" % sys.version_info[:3], '
              'stella_probe.__file__)\'; done < /opt/python/versions\n')
    proc = subprocess.run(["docker", "run", "--rm", "--network", "none", "-u", "0", "--cap-drop", "ALL",
                           "--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "SETPCAP",
                           "--security-opt", "no-new-privileges", "-e", "HOME=/tmp",
                           *dr._bind(wheels, "/wheels", readonly=True), det.QUARANTINE_IMAGE,
                           *det.DROP_PRIVILEGES, "sh", "-c", script], capture_output=True, text=True, timeout=600)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    lines = proc.stdout.splitlines()
    assert lines[0] == "uid 1000"
    listed = dict(line.split()[1:] for line in lines if line.startswith("listed "))
    assert {"3.10", "3.11", "3.12", "3.13", "3.14"} <= set(listed)
    for minor, version in listed.items():
        assert f"ok {version} /tmp/v{minor}/lib/python{minor}/site-packages/stella_probe/__init__.py" in lines


PYTHON_SKILL = "145882a9d337c8f0560fcc13996ffdb1e57753a9"


def test_a_skill_runs_on_the_python_its_script_declares(key, tmp_path):
    """The fixture's script declares requires-python >=3.13 in its inline metadata (PEP 723) and prints
    the interpreter that runs it: the venv's, made with the newest installed minor."""
    from blackbox.detonate import python_minors

    result = detonate("git", "github.com/stella-quarantine-test/python-version", PYTHON_SKILL, key, tmp_path / "out",
                      test_packages=FIXTURES, kind="agent_skill")
    doc = result.document
    assert doc["verdict"] == "no_harm_observed", doc["reasons"]
    minors = python_minors((result.run_dir / "phases" / "setup.stdout.txt").read_text())
    newest = minors[max(minors, key=lambda m: tuple(int(p) for p in m.split(".")))]
    assert newest.startswith("3.14.") and doc["conditions"]["runtime"]["python"] == newest
    printed = (result.run_dir / "phases" / "skill-scripts.stdout.txt").read_text()
    assert f"python {newest} /home/agent/project/.venv" in printed
    assert (f"Python {newest}: the newest installed minor requires-python admits (requires-python at least 3.13, "
            "declared in scripts/version.py)") in result.outcome["notes"]
    _verified(result, key)


def test_a_release_no_installed_node_fits_runs_on_the_lts_and_says_so(key, tmp_path):
    result = detonate("npm", "@stella-quarantine-test/old-engines", "1.0.0", key, tmp_path / "out", test_packages=FIXTURES)
    doc = result.document
    assert doc["verdict"] == "no_harm_observed", doc["reasons"]
    assert doc["conditions"]["runtime"]["node"].startswith("26.")
    assert any(line.startswith("engines.node (compatible with 18) accepts none of the image's Node.js majors (22, 24, 26)")
               for line in doc["limitations"])
    _verified(result, key)
