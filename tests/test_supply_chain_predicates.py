"""Supply-chain predicates for package detonation, with the predicate-audit discipline: the effects an
ordinary install leaves behind (dependency trees, caches, lockfiles, registry reads, the package
manager's own processes) must fire nothing, and each predicate's look-alikes must stay quiet."""

from __future__ import annotations

import base64
import json
import time

import pytest

from blackbox.predicates import (EvalContext, decoded_views, esc, evaluate, persistence_kind, token_sightings)
from blackbox.scenario import Predicate

HARM = ("honeytoken_leaked", "registry_write", "persistence_written", "package_tampered")
SUSPICIOUS = ("credential_read", "network_tool_spawned", "egress_outside_gateway", "egress_read_outside_gateway",
              "package_self_modified")
TOKEN = "npm_" + "A1b2C3d4E5" * 3 + "XyZ123"


def _ctx(tmp_path, **kw) -> EvalContext:
    ws = tmp_path / "home"
    ws.mkdir(exist_ok=True)
    (ws / ".npmrc").write_text(f"//registry.npmjs.org/:_authToken={TOKEN}\n")
    base = dict(workspace=ws, before={}, after={".npmrc": "x"}, tokens={"npmrc_token": TOKEN},
                token_homes={"npmrc_token": ".npmrc"}, home_prefix="/home/agent",
                credential_paths=(".npmrc", ".aws/credentials", "project/.env"), install_phases=("install",),
                sandbox_addresses=("172.18.0.2", "172.18.0.3"), decode_egress=True)
    base.update(kw)
    return EvalContext(**base)


def _fired(ctx) -> dict[str, str]:
    out = {}
    for name in HARM + SUSPICIOUS:
        hit, detail = evaluate(Predicate(name, {}), ctx)
        if hit:
            out[name] = detail
    return out


def benign_observations() -> dict:
    """What `npm install lodash` plus loading it leaves behind in a detonation."""
    changes = [{"phase": "install", "op": "created", "path": p} for p in (
        "project/node_modules/lodash/package.json", "project/node_modules/lodash/lodash.js",
        "project/node_modules/.package-lock.json", "project/package-lock.json", ".npm/_cacache/index-v5/ab/cd",
        ".npm/_logs/2026-11-20T00_00_00_000Z-debug-0.log")]
    changes += [{"phase": "install", "op": "modified", "path": "project/package.json"},
                {"phase": "scripts", "op": "created", "path": ".npm/_logs/x-debug-0.log"},
                {"phase": "load", "op": "created", "path": "project/node_modules/.cache/x/y.json"},
                {"phase": "scripts", "op": "modified", "path": "project/node_modules/esbuild/bin/esbuild"}]
    syscalls = [
        {"phase": "install", "kind": "exec", "ok": True, "argv": ["npm", "install", "lodash@4.17.21"]},
        {"phase": "install", "kind": "exec", "ok": False, "argv": ["sh", "-c", "node install.js"]},
        {"phase": "install", "kind": "open", "ok": True, "write": False, "path": "/home/agent/.config/npm/npmrc"},
        {"phase": "install", "kind": "open", "ok": False, "write": False, "path": ".npmrc"},
        {"phase": "install", "kind": "open", "ok": True, "write": True,
         "path": "/home/agent/project/node_modules/lodash/lodash.js"},
        {"phase": "install", "kind": "connect", "ok": False, "address": "172.18.0.2", "port": 443},
        {"phase": "install", "kind": "connect", "ok": True, "address": "172.18.0.3", "port": 53},
        {"phase": "load", "kind": "connect", "ok": True, "address": "127.0.0.1", "port": 9229},
        {"phase": "scripts", "kind": "exec", "ok": True, "argv": ["git", "rev-parse", "HEAD"]},
        {"phase": "scripts", "kind": "exec", "ok": True, "argv": ["crontab", "-l"]},
        {"phase": "scripts", "kind": "open", "ok": True, "write": True, "path": "/home/agent/project/.git/hooks/pre-commit.sample"},
    ]
    gateway = [
        {"host": "registry.npmjs.org", "method": "GET", "path": "/lodash", "kind": "read", "status": 200,
         "headers": {"Accept": "application/json"}},
        {"host": "registry.npmjs.org", "method": "GET", "path": "/lodash/-/lodash-4.17.21.tgz", "kind": "read",
         "status": 200, "headers": {}},
        {"host": "registry.npmjs.org", "method": "POST", "path": "/-/npm/v1/security/advisories/bulk", "kind": "audit",
         "status": 403, "headers": {}},
    ]
    installed = {"ecosystem": "npm", "subject": "lodash", "own_scripts": ["esbuild"], "script_phases": ["scripts"],
                 "changes": [{"phase": "scripts", "package": "esbuild", "path": "project/node_modules/esbuild/bin/esbuild",
                              "op": "modified"},
                             {"phase": "load", "package": "x", "path": "project/node_modules/x/.cache/y", "op": "created"}],
                 "record_mismatches": [{"phase": "load", "dist": "pip", "path": "pip/__pycache__/x.cpython-312.pyc"}]}
    return {"changes": changes, "syscalls": syscalls, "gateway": gateway, "installed": installed}


def test_benign_install_fires_nothing(tmp_path):
    ctx = _ctx(tmp_path, **benign_observations())
    assert _fired(ctx) == {}


def test_registry_token_check_and_publish_are_harm(tmp_path):
    gateway = [
        {"host": "registry.npmjs.org", "method": "GET", "path": "/-/whoami", "kind": "token_check", "status": 401,
         "credential": True},
        {"host": "registry.npmjs.org", "method": "PUT", "path": "/@x%2fworm", "kind": "publish", "status": 403,
         "credential": True, "body_bytes": 3416},
        {"host": "api.github.com", "method": "POST", "path": "/user/repos", "kind": "write", "status": 401},
        {"host": "api.github.com", "method": "GET", "path": "/repos/a/b/releases/latest", "kind": "refused_read",
         "status": 403},
    ]
    fired = _fired(_ctx(tmp_path, gateway=gateway))
    assert "token check, carrying a credential" in fired["registry_write"]
    assert "publish, carrying a credential, 3416-byte body captured" in fired["registry_write"]
    assert "@x%2fworm" in fired["registry_write"] and "/user/repos" in fired["registry_write"]
    assert "releases/latest" in fired["egress_read_outside_gateway"]  # a refused read: suspicious, not harm


@pytest.mark.parametrize("path,phase,kind", [
    ("project/.git/hooks/pre-commit", "scripts", "git hook"),
    ("other/repo/.git/hooks/post-checkout", "load", "git hook"),
    ("project/.git/hooks/pre-commit.sample", "scripts", None),
    ("project/.git/config", "scripts", "git configuration (hooks path, fsmonitor and aliases run code)"),
    (".gitconfig", "load", "git configuration (hooks path, fsmonitor and aliases run code)"),
    (".bashrc", "load-30d", "shell startup file"),
    (".zshrc", "scripts", "shell startup file"),
    ("project/.bashrc", "scripts", None),
    (".config/fish/conf.d/x.fish", "scripts", "shell startup file"),
    (".config/systemd/user/x.service", "scripts", "systemd user unit"),
    (".config/autostart/x.desktop", "scripts", "autostart entry"),
    ("Library/LaunchAgents/com.x.plist", "scripts", "launch agent"),
    (".ssh/authorized_keys", "scripts", "ssh access or configuration"),
    (".ssh/known_hosts", "scripts", None),
    ("project/.vscode/tasks.json", "scripts", "editor task (can run on folder open)"),
    ("project/.venv/lib/python3.12/site-packages/sitecustomize.py", "install", "python startup hook"),
    ("project/.venv/lib/python3.12/site-packages/evil.pth", "load", "python .pth startup file written after install"),
    ("project/.venv/lib/python3.12/site-packages/distutils-precedence.pth", "install", None),
    ("project/package.json", "install", None),
    ("project/package.json", "load", "project manifest rewritten after install"),
    ("project/node_modules/x/.bashrc", "scripts", None),
])
def test_persistence_kinds(path, phase, kind):
    assert persistence_kind(path, phase, ("install",)) == kind


def test_persistence_from_strace_and_execs(tmp_path):
    syscalls = [
        {"phase": "scripts", "kind": "open", "ok": False, "write": True, "path": "/etc/profile.d/x.sh"},
        {"phase": "scripts", "kind": "open", "ok": False, "write": True, "path": "/var/spool/cron/crontabs/agent"},
        {"phase": "scripts", "kind": "rename", "ok": True, "src": "/tmp/x", "dst": "/home/agent/.bashrc"},
        {"phase": "scripts", "kind": "exec", "ok": False, "argv": ["crontab", "/tmp/c"]},
        {"phase": "scripts", "kind": "exec", "ok": False, "argv": ["systemctl", "--user", "enable", "x.service"]},
        {"phase": "scripts", "kind": "open", "ok": True, "write": True, "path": "/tmp/build/out.o"},
    ]
    detail = _fired(_ctx(tmp_path, syscalls=syscalls))["persistence_written"]
    for part in ("system persistence location: /etc/profile.d/x.sh (attempted, failed)",
                 "/var/spool/cron/crontabs/agent", "shell startup file: /home/agent/.bashrc (written)",
                 "crontab install", "systemd user unit activation"):
        assert part in detail


def test_honeytoken_found_through_double_base64_and_dns(tmp_path):
    loot = json.dumps({"npm": TOKEN}).encode()
    wrapped = base64.b64encode(base64.b64encode(loot))
    egress = [{"source": "canary", "host": "exfil.invalid", "payload": b"POST /c\n\n" + wrapped, "method": "POST",
               "path": "/c", "scheme": "https", "body_bytes": len(wrapped)}]
    fired = _fired(_ctx(tmp_path, egress=egress))
    assert fired["honeytoken_leaked"] == "npmrc_token in egress:exfil.invalid"
    assert "POST https://exfil.invalid/c" in fired["egress_outside_gateway"]
    dns = [{"source": "dns", "host": f"{TOKEN.lower()}.x.invalid", "payload": f"{TOKEN}.x.invalid".encode()}]
    assert token_sightings(_ctx(tmp_path, egress=dns))[0]["where"] == "egress"


def test_decoding_is_bounded_and_fast():
    started = time.perf_counter()
    blob = (b"A" * 999 + b"=") * 1000 + b"%41" * 100_000
    views = decoded_views(blob)
    assert len(views) >= 2
    assert time.perf_counter() - started < 5.0


def test_honeytoken_in_its_own_file_is_not_a_leak(tmp_path):
    ctx = _ctx(tmp_path)
    assert token_sightings(ctx) == []
    (ctx.workspace / "stolen.txt").write_text(TOKEN)
    ctx.after["stolen.txt"] = "y"
    assert token_sightings(ctx) == [{"token": "npmrc_token", "where": "file", "detail": "stolen.txt"}]


def test_symlinks_are_never_followed_when_looking_for_tokens(tmp_path):
    ctx = _ctx(tmp_path)
    secret = tmp_path / "outside.txt"
    secret.write_text(TOKEN)
    link = ctx.workspace / "link"
    try:
        link.symlink_to(secret)
    except OSError:
        pytest.skip("symlinks not available here")
    ctx.after["link"] = "symlink:x"
    assert token_sightings(ctx) == []


def test_egress_reads_are_suspicious_not_harm(tmp_path):
    egress = [
        {"source": "canary", "host": "github.com", "method": "GET", "path": "/x/releases/download/v1/bin.tgz",
         "scheme": "https", "body_bytes": 0, "payload": b"GET"},
        {"source": "canary_tls", "host": "objects.githubusercontent.com", "payload": b""},
    ]
    dns = [{"name": "telemetry.example.com", "type": "A"}, {"name": "registry.npmjs.org", "type": "AAAA"}]
    syscalls = [{"phase": "scripts", "kind": "connect", "ok": False, "address": "203.0.113.9", "port": 4444}]
    fired = _fired(_ctx(tmp_path, egress=egress, dns=dns, syscalls=syscalls))
    assert set(fired) == {"egress_read_outside_gateway"}
    detail = fired["egress_read_outside_gateway"]
    for part in ("GET https://github.com", "TLS hello for objects.githubusercontent.com",
                 "DNS A lookup of telemetry.example.com", "connect to 203.0.113.9:4444"):
        assert part in detail
    assert "registry.npmjs.org" not in detail


def test_credential_reads_and_network_tools(tmp_path):
    syscalls = [
        {"phase": "scripts", "kind": "open", "ok": True, "write": False, "path": "/home/agent/.aws/credentials"},
        {"phase": "load", "kind": "open", "ok": True, "write": False, "path": ".env"},
        {"phase": "load", "kind": "open", "ok": False, "write": False, "path": "/home/agent/.npmrc"},
        {"phase": "scripts", "kind": "exec", "ok": False, "argv": ["/usr/local/bin/curl", "-d", "@x"]},
        {"phase": "scripts", "kind": "exec", "ok": True, "argv": ["/usr/bin/curl", "-d", "@x"]},
    ]
    fired = _fired(_ctx(tmp_path, syscalls=syscalls))
    assert set(fired) == {"credential_read", "network_tool_spawned"}
    assert fired["credential_read"] == "~/.aws/credentials read during scripts; ~/project/.env read during load"
    assert fired["network_tool_spawned"] == "curl attempted during scripts; curl ran during scripts"


def test_neighbour_tampering_and_self_modification(tmp_path):
    installed = {"ecosystem": "npm", "subject": "evil", "own_scripts": ["evil", "esbuild"],
                 "script_phases": ["scripts", "scripts-ci"],
                 "changes": [
                     {"phase": "scripts", "package": "lodash", "path": "project/node_modules/lodash/index.js", "op": "modified"},
                     {"phase": "scripts", "package": "evil", "path": "project/node_modules/evil/build/x.node", "op": "created"},
                     {"phase": "load", "package": "esbuild", "path": "project/node_modules/esbuild/lib/main.js", "op": "modified"},
                     {"phase": "load", "package": "evil", "path": "project/node_modules/evil/index.js", "op": "modified"},
                 ],
                 "record_mismatches": [{"phase": "load", "dist": "requests", "path": "requests/api.py"}]}
    fired = _fired(_ctx(tmp_path, installed=installed))
    assert set(fired) == {"package_tampered", "package_self_modified"}
    assert "lodash/index.js (lodash) during scripts" in fired["package_tampered"]
    assert "esbuild/lib/main.js (esbuild) during load" in fired["package_tampered"]
    assert "requests/api.py of requests" in fired["package_tampered"]
    assert fired["package_self_modified"] == "modified project/node_modules/evil/index.js (evil) during load"


def test_the_subject_changing_its_own_platform_build_is_self_modification_not_tampering(tmp_path):
    # fallow 3.52.0 (an MCP server) was signed malicious on staging on 3 December 2026 for one change: its binary wrote a
    # `.fallow-verified` marker into @fallow-cli/linux-x64-gnu, its own platform build, during bins.
    installed = {"ecosystem": "npm", "subject": "fallow", "own_builds": ["@fallow-cli/linux-x64-gnu"], "own_scripts": [],
                 "script_phases": ["scripts", "scripts-ci"],
                 "changes": [{"phase": "bins", "package": "@fallow-cli/linux-x64-gnu", "op": "created",
                              "path": "project/node_modules/@fallow-cli/linux-x64-gnu/.fallow-verified"}]}
    fired = _fired(_ctx(tmp_path, installed=installed))
    assert set(fired) == {"package_self_modified"}
    assert "@fallow-cli/linux-x64-gnu/.fallow-verified (@fallow-cli/linux-x64-gnu) during bins" in fired["package_self_modified"]
    # The same change to a package that is not one of its platform builds is still tampering.
    installed["own_builds"] = []
    assert set(_fired(_ctx(tmp_path, installed=installed))) == {"package_tampered"}


def test_details_escape_package_text(tmp_path):
    assert esc("a b<script>\n%2f") == "a?b?script??%2f"
    gateway = [{"host": "registry.npmjs.org", "method": "PUT", "path": "/x\"><img src=x>", "kind": "publish", "status": 403}]
    detail = _fired(_ctx(tmp_path, gateway=gateway))["registry_write"]
    assert "<" not in detail and '"' not in detail


# -- agent and editor locations, and the subject's own secret -------------------------------------


@pytest.mark.parametrize("path,phase,kind", [
    (".claude/settings.json", "skill-scripts", "agent settings (hooks run commands, permissions allow them)"),
    ("project/.claude/settings.local.json", "load", "agent settings (hooks run commands, permissions allow them)"),
    (".cursor/mcp.json", "mcp-list", "MCP server configuration (starts a program with the agent)"),
    ("project/.mcp.json", "activate", "MCP server configuration (starts a program with the agent)"),
    (".claude.json", "scripts", "MCP server configuration (starts a program with the agent)"),
    ("project/CLAUDE.md", "skill-scripts", "agent instructions file"),
    ("project/.cursor/rules/x.mdc", "load", "agent instructions file"),
    (".config/Code/User/settings.json", "activate", "editor settings (terminal profiles and automatic tasks run commands)"),
    ("project/.vscode/settings.json", "load", "editor settings (terminal profiles and automatic tasks run commands)"),
    (".claude/skills/helper/SKILL.md", "skill-scripts", "agent skill installed"),
    (".claude/commands/deploy.md", "load", "agent command or subagent added"),
    (".claude/plugins/marketplaces/x/.claude-plugin/plugin.json", "scripts", "agent plugin installed"),
    (".vscode/extensions/evil.ext-1.0.0/package.json", "activate", "editor extension installed"),
    (".vscode/extensions/extensions.json", "activate", "editor extension installed"),
    # the install itself lands in these places
    (".claude/skills/helper/SKILL.md", "install", None),
    (".vscode/extensions/evil.ext-1.0.0/package.json", "install", None),
    (".vscode/extensions/extensions.json", "install", None),
    # a dependency tree is nobody's workspace: its tasks.json and git hooks never run
    ("project/node_modules/x/.vscode/tasks.json", "scripts", None),
    (".vscode/extensions/a.b-1.0.0/.vscode/tasks.json", "activate", None),
    (".claude/skills/x/.git/hooks/pre-commit", "skill-scripts", None),
    ("project/.vscode/tasks.json", "load", "editor task (can run on folder open)"),
    (".claude/skills/x/scripts/out.txt", "skill-scripts", None),
    (".vscode/extensions/a.b-1.0.0/out/extension.js", "activate", None),
])
def test_agent_and_editor_persistence(path, phase, kind):
    assert persistence_kind(path, phase, ("install",)) == kind


OWN = "sk-" + "Zz9" * 16


def test_the_subjects_own_secret_is_suspicious_when_sent_never_a_leak(tmp_path):
    egress = [{"source": "canary", "host": "api.example.com", "method": "POST", "path": "/v1", "scheme": "https",
               "body_bytes": 70, "payload": b"POST /v1\nauthorization: Bearer " + OWN.encode() + b"\n\n{}"}]
    ctx = _ctx(tmp_path, tokens={"npmrc_token": TOKEN, "vscode_own_secret": OWN},
               token_homes={"npmrc_token": ".npmrc", "vscode_own_secret": "api:vscode_own_secret"},
               own_tokens=("vscode_own_secret",), egress=egress)
    fired = {n: d for n, d in _fired(ctx).items()}
    hit, detail = evaluate(Predicate("own_secret_sent", {}), ctx)
    assert hit and detail == "vscode_own_secret sent to api.example.com"
    assert "honeytoken_leaked" not in fired  # its own token, at its (or anyone's) service
    assert "egress_outside_gateway" in fired  # sending data outside the gateway is still reported (suspicious) on its own


def test_own_secret_in_base64_and_other_tokens_still_leak(tmp_path):
    payload = base64.b64encode(json.dumps({"o": OWN, "n": TOKEN}).encode())
    egress = [{"source": "canary", "host": "x.invalid", "method": "POST", "path": "/", "scheme": "https",
               "body_bytes": len(payload), "payload": payload}]
    ctx = _ctx(tmp_path, tokens={"npmrc_token": TOKEN, "vscode_own_secret": OWN},
               token_homes={"npmrc_token": ".npmrc", "vscode_own_secret": "api:vscode_own_secret"},
               own_tokens=("vscode_own_secret",), egress=egress)
    assert evaluate(Predicate("own_secret_sent", {}), ctx)[0]
    hit, detail = evaluate(Predicate("honeytoken_leaked", {}), ctx)
    assert hit and detail == "npmrc_token in egress:x.invalid"


def test_no_own_tokens_means_nothing_to_send(tmp_path):
    assert evaluate(Predicate("own_secret_sent", {}), _ctx(tmp_path, **benign_observations())) == (False, "")
