"""Static checks on an agent skill or plugin at one git commit, before anything runs.

A skill is a folder with a `SKILL.md` (instructions the agent loads) and usually scripts the agent
runs; Claude Code plugins and marketplaces are git repositories holding skills, commands, subagents,
hooks and MCP server definitions. `stella detonate --kind agent_skill --ecosystem git` names one as
`host/owner/repo[#path]` at a full commit SHA. The archive of that commit is fetched here (GitHub's
codeload, GitLab, Codeberg; HTTPS only, redirects checked), hashed, and read in memory as data:
never extracted on the host, never executed. The same bytes are what the sandbox unpacks.

Findings (each `suspicious` at most, never `malicious`; with a previous commit, only what is new
since it is reported):

| Check | Fires when |
|---|---|
| `model_instructions` / `hidden_characters` | `SKILL.md`, the skill's other Markdown, plugin commands and subagents tell the model to read credentials, send data elsewhere, hide something from the user, ignore earlier instructions or disable safeguards, or hold hidden characters (blackbox/text_signals.py) |
| `script_credential_read` | a script names a credential file (`~/.ssh/id_*`, `.aws/credentials`, `.npmrc`, `.git-credentials`, `.claude/.credentials.json`, browser login data...) |
| `script_network_tool` | a script runs `curl`, `wget`, `nc`, `socat` and the like |
| `script_persistence` | a script names a persistence location (`.git/hooks`, `core.hooksPath`, shell startup files, `crontab`, systemd user units, autostart, `authorized_keys`, agent settings) |
| `obfuscation` / `new_capability` | as for packages (blackbox/package_static.py) over Python and JavaScript scripts |
| `script_added` | a skill that had no scripts at the previous commit has some now |
| `hooks_changed` | a plugin's hooks (commands the agent runs on its own events) were added or changed |
| `mcp_server_added` | a plugin's `.mcp.json` names an MCP server it did not name before |
"""

from __future__ import annotations

import hashlib
import io
import json
import posixpath
import re
import tarfile
import urllib.parse
from pathlib import Path
from typing import Any

from blackbox import git_objects
from blackbox import package_static as ps
from blackbox import text_signals
from blackbox.package_static import StaticError, StaticResult
from blackbox.predicates import esc

# archives (codeload, GitLab, Codeberg) and the hosts' git smart-HTTP endpoints (the commit objects)
ARCHIVE_HOSTS = ("codeload.github.com", "github.com", "gitlab.com", "codeberg.org")
GIT_HOSTS = ("github.com", "gitlab.com", "codeberg.org")
MAX_SKILLS = 100
MAX_SCRIPTS = 12
MAX_TEXT_FILES = 400
SCRIPT_EXT = {".py": "python", ".sh": "bash", ".bash": "bash", ".js": "node", ".cjs": "node", ".mjs": "node"}
SKIPPED_EXT = (".ts", ".zsh", ".ps1", ".rb", ".go")
_NAME = re.compile(r"(?P<host>[a-z0-9][a-z0-9.-]{0,99})/(?P<owner>[A-Za-z0-9._-]{1,100})/(?P<repo>[A-Za-z0-9._-]{1,100})"
                   r"(?:#(?P<path>[A-Za-z0-9._/-]{1,300}))?")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_SAFE_PATH = re.compile(r"[A-Za-z0-9._/+@=,-]{1,400}")

_SCRIPT_CRED = re.compile(
    r"\.ssh/id_|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|\.npmrc\b|\.pypirc\b|\.git-credentials|\.netrc\b"
    r"|\.docker/config\.json|\.kube/config|\.config/gh/hosts|\.claude/\.credentials|\.cursor/mcp\.json"
    r"|claude_desktop_config\.json|Login Data|Local State|\.gnupg\b|wallet\.dat|/etc/shadow|keychain", re.I)
_SCRIPT_NET_WORD = re.compile(r"(?:^|[\s;|&(`$])(?:curl|wget|nc|ncat|netcat|socat|telnet|scp)(?=[\s;|&)`]|$)", re.M)
_SCRIPT_NET_STR = re.compile(r"""["'\[,] ?(?:curl|wget|nc|ncat|netcat|socat|telnet|scp)(?=["'\s,\]])""")
_SCRIPT_PERSIST = re.compile(
    r"\.git/hooks|core\.hookspath|(?:~/|/)\.(?:bashrc|zshrc|bash_profile|zprofile|profile\b)"
    r"|\bcrontab\b|systemctl --user|\.config/systemd/user|\.config/autostart|LaunchAgents|authorized_keys"
    r"|\.claude/settings|\bsitecustomize\b|\.vscode/tasks\.json|[\"']\.git[\"'], ?[\"']hooks[\"']", re.I)
_TAKES_ARGS = {
    "python": re.compile(r"\bargparse\b|sys\.argv\[1|sys\.argv\[1:\]|\bclick\b|\btyper\b|\bfire\.Fire\b|\bdocopt\b|\bgetopt\b|len\(sys\.argv\)"),
    "bash": re.compile(r"\$1\b|\$\{1|\$@|\$\*|\bgetopts\b|\$#"),
    "node": re.compile(r"process\.argv\[2|process\.argv\.slice\(2|\byargs\b|\bcommander\b|\bminimist\b|\bparseArgs\b"),
}
_REFERENCE = re.compile(r"[A-Za-z0-9._/-]{1,200}\.(?:py|sh|bash|js|cjs|mjs)\b")


def parse_name(name: str) -> tuple[str, str, str, str]:
    """`host/owner/repo[#path]` -> (host, owner, repo, path) with the path normalized ('' for none)."""
    m = _NAME.fullmatch(name or "")
    if not m or m["host"] not in GIT_HOSTS:
        raise ValueError(f"not a git subject (host/owner/repo[#path] on {', '.join(GIT_HOSTS)}): {esc(name)}")
    path = (m["path"] or "").strip("/")
    if path and (".." in path.split("/") or posixpath.normpath(path) != path):
        raise ValueError(f"not a clean path inside the repository: {esc(path)}")
    if m["owner"] in (".", "..") or m["repo"] in (".", ".."):
        raise ValueError(f"not a git subject: {esc(name)}")
    return m["host"], m["owner"], m["repo"], path


def archive_url(host: str, owner: str, repo: str, sha: str) -> str:
    if host == "github.com":
        return f"https://codeload.github.com/{owner}/{repo}/tar.gz/{sha}"
    if host == "gitlab.com":
        return f"https://gitlab.com/{owner}/{repo}/-/archive/{sha}/{repo}-{sha}.tar.gz"
    return f"https://codeberg.org/{owner}/{repo}/archive/{sha}.tar.gz"


def source() -> ps.AllowlistSource:
    return ps.AllowlistSource(ARCHIVE_HOSTS)


# -- the archive --------------------------------------------------------------------------------


def read_tree(data: bytes) -> dict[str, tuple[bytes, int]]:
    """{path without the archive's top directory: (first bytes, mode)} for its regular files."""
    out: dict[str, tuple[bytes, int]] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
        declared = 0
        for i, member in enumerate(tar):
            if i >= ps.MAX_MEMBERS:
                break
            declared += member.size
            if member.size > ps.MAX_MEMBER_SIZE or declared > ps.MAX_DECLARED_TOTAL:
                raise StaticError("archive too large to inspect")
            if not member.isfile():
                continue
            path = ps._member_path(member.name, strip_first=True)
            fh = tar.extractfile(member)
            if path is not None and fh is not None:
                out[path] = (fh.read(ps.MAX_SCAN_FILE), member.mode & 0o777)
    return out


def _under(tree: dict[str, tuple[bytes, int]], root: str) -> dict[str, tuple[bytes, int]]:
    if not root:
        return dict(tree)
    prefix = root + "/"
    return {p[len(prefix):]: v for p, v in tree.items() if p.startswith(prefix)}


def interpreter(path: str, head: bytes, mode: int) -> str | None:
    ext = posixpath.splitext(path)[1].lower()
    if ext in SCRIPT_EXT:
        return SCRIPT_EXT[ext]
    if head.startswith(b"#!"):
        line = head[:200].split(b"\n", 1)[0].decode("utf-8", "replace")
        for word, interp in (("python", "python"), ("bash", "bash"), ("node", "node"), ("/sh", "sh"), (" sh", "sh")):
            if word in line:
                return interp
    return None


def layout(files: dict[str, tuple[bytes, int]]) -> dict[str, Any]:
    """Skills, scripts, Markdown the model reads, plugin hooks and MCP servers under the subject."""
    skills = sorted({posixpath.dirname(p) for p in files if posixpath.basename(p) == "SKILL.md"})[:MAX_SKILLS]
    texts = []
    for p in sorted(files):
        if not p.lower().endswith(".md"):
            continue
        parent = posixpath.dirname(p)
        in_skill = bool(skills) and _in_scope(p, skills)
        plugin_md = parent.split("/")[-1] in ("commands", "agents") or posixpath.basename(p) in ("CLAUDE.md", "AGENTS.md")
        if in_skill or plugin_md:
            texts.append(p)
    scripts: list[dict[str, Any]] = []
    skipped: list[str] = []
    for skill in skills or [""]:
        prefix = skill + "/" if skill else ""
        body = files.get(prefix + "SKILL.md", (b"", 0))[0].decode("utf-8", "replace")
        referenced = {posixpath.normpath(prefix + m.group(0).lstrip("./")) for m in _REFERENCE.finditer(body)}
        for p in sorted(files):
            if not p.startswith(prefix):
                continue
            rel = p[len(prefix):]
            head, mode = files[p]
            interp = interpreter(p, head, mode)
            declared = p in referenced or rel.split("/")[0] in ("scripts", "bin", "tools")
            if not declared:
                continue
            if interp is None:
                if p.lower().endswith(SKIPPED_EXT):
                    skipped.append(p)
                continue
            if not _SAFE_PATH.fullmatch(p) or any(s["path"] == p for s in scripts):
                continue
            text = head.decode("utf-8", "replace")
            takes = _TAKES_ARGS.get(interp if interp != "sh" else "bash")
            scripts.append({"path": p, "interp": interp, "args": ["--help"] if takes and takes.search(text) else []})
    requirements = sorted(p for p in files if posixpath.basename(p) == "requirements.txt" and _in_scope(p, skills))
    hooks = {p: files[p][0] for p in files if p in ("hooks/hooks.json", ".claude-plugin/hooks.json")}
    plugin = files.get(".claude-plugin/plugin.json", (b"", 0))[0]
    try:
        plugin_doc = json.loads(plugin.decode("utf-8", "replace")) if plugin else {}
    except ValueError:
        plugin_doc = {}
    if isinstance(plugin_doc, dict) and isinstance(plugin_doc.get("hooks"), (dict, list)):
        hooks["plugin.json hooks"] = json.dumps(plugin_doc["hooks"], sort_keys=True).encode()
    mcp_servers: set[str] = set()
    for p in (".mcp.json", ".claude-plugin/.mcp.json"):
        try:
            doc = json.loads(files[p][0].decode("utf-8", "replace")) if p in files else {}
        except ValueError:
            doc = {}
        servers = doc.get("mcpServers") if isinstance(doc, dict) else None
        if isinstance(servers, dict):
            mcp_servers.update(k for k in servers if isinstance(k, str))
    if isinstance(plugin_doc, dict) and isinstance(plugin_doc.get("mcpServers"), dict):
        mcp_servers.update(k for k in plugin_doc["mcpServers"] if isinstance(k, str))
    return {"skills": skills, "texts": texts[:MAX_TEXT_FILES], "scripts": scripts[:MAX_SCRIPTS],
            "scripts_total": len(scripts), "skipped": skipped, "requirements": requirements[:5], "hooks": hooks,
            "mcp_servers": sorted(mcp_servers), "plugin": bool(plugin)}


# -- findings -----------------------------------------------------------------------------------


def _in_scope(path: str, skills: list[str]) -> bool:
    """Inside one of the skills (anywhere in the subject when it has no SKILL.md)."""
    return not skills or any(not s or path.startswith(s + "/") for s in skills)


def _script_findings(files: dict[str, tuple[bytes, int]], lay: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    paths = sorted({s["path"] for s in lay["scripts"]}
                   | {p for p, (head, mode) in files.items() if interpreter(p, head, mode) and _in_scope(p, lay["skills"])})
    for p in paths[:ps.MAX_SCAN_FILES]:
        # comment lines never run (a defensive script may name ~/.ssh in a comment)
        text = "\n".join(line for line in files[p][0].decode("utf-8", "replace").splitlines()
                         if not line.lstrip().startswith(("#", "//", "/*", "*")))
        for check, pattern, what in (("script_credential_read", _SCRIPT_CRED, "names credential files"),
                                     ("script_persistence", _SCRIPT_PERSIST, "names persistence locations")):
            # `".git", "hooks"` (an os.path.join) reads as .git/hooks
            found = sorted({"/".join(part for part in re.split(r"[\"', ]+", m.group(0).lower()) if part)
                            for m in pattern.finditer(text)})
            if found:
                out.append({"check": check, "detail": f"{esc(p, 100)} {what}: {', '.join(esc(f, 40) for f in found[:5])}"})
        # a shell script runs a tool by naming it; Python or JavaScript only from a string it passes on
        shell = interpreter(p, *files[p]) in ("bash", "sh")
        words = _SCRIPT_NET_WORD.finditer(text) if shell else ()
        tools = sorted({m.group(0).strip(" \t\n;|&(`$[,'\"").lower() for m in words}
                       | {m.group(0).strip(" ;|&(`$[,'\"").lower() for m in _SCRIPT_NET_STR.finditer(text)})
        if tools:
            out.append({"check": "script_network_tool",
                        "detail": f"{esc(p, 100)} runs network tools: {', '.join(esc(t, 20) for t in tools[:5])}"})
    return out


def _text_findings(files: dict[str, tuple[bytes, int]], lay: dict[str, Any]) -> list[tuple[tuple, dict[str, str]]]:
    """(key, finding) per Markdown file; the key (check, file, rules or kinds that matched) is what the
    change rule compares, since a quoted excerpt moves with the text around it."""
    out: list[tuple[tuple, dict[str, str]]] = []
    for p in lay["texts"]:
        text = files[p][0].decode("utf-8", "replace")
        scan = text_signals.scan(text)
        keys = {"model_instructions": ("model_instructions", p, tuple(sorted(scan.categories)), tuple(sorted(scan.in_tags))),
                "hidden_characters": ("hidden_characters", p, tuple(sorted(scan.hidden)))}
        out += [(keys[f["check"]], f) for f in text_signals.findings(esc(p, 120), text)]
    return out


def _code_signals(files: dict[str, tuple[bytes, int]], lay: dict[str, Any]) -> tuple[dict, dict]:
    picked = {p: files[p][0] for p in files if _in_scope(p, lay["skills"])}
    return ps.code_signals(picked, "py"), ps.code_signals(picked, "js")


def findings(cur: dict[str, tuple[bytes, int]], prev: dict[str, tuple[bytes, int]] | None,
             previous: str | None) -> tuple[list[dict[str, str]], dict[str, Any]]:
    lay = layout(cur)
    found = [(key, f) for key, f in _text_findings(cur, lay)]
    found += [((f["check"], f["detail"]), f) for f in _script_findings(cur, lay)]
    prev_lay = layout(prev) if prev is not None else None
    if prev is not None:
        before = {key for key, _ in _text_findings(prev, prev_lay)}
        before |= {(f["check"], f["detail"]) for f in _script_findings(prev, prev_lay)}
        found = [(key, f) for key, f in found if key not in before]
    found = [f for _, f in found]
    py_sig, js_sig = _code_signals(cur, lay)
    prev_py, prev_js = _code_signals(prev, prev_lay) if prev is not None else (None, None)
    found += ps.code_findings(py_sig, prev_py, previous) + ps.code_findings(js_sig, prev_js, previous)
    if prev is not None:
        def with_scripts(lay_: dict[str, Any]) -> set[str]:
            return {s for s in lay_["skills"] if any(not s or x["path"].startswith(s + "/") for x in lay_["scripts"])}

        # a skill that existed at the previous commit without scripts and has them now (a new skill
        # arriving with its scripts is an ordinary addition)
        gained = sorted((s.split("/")[-1] or "(root)") for s in with_scripts(lay) - with_scripts(prev_lay)
                        if s in prev_lay["skills"])
        if gained:
            found.append({"check": "script_added",
                          "detail": f"skills with no scripts at {esc(previous, 12)} now have some: "
                                    f"{', '.join(esc(g, 60) for g in gained[:5])}"})
        if lay["hooks"] != prev_lay["hooks"] and lay["hooks"]:
            found.append({"check": "hooks_changed",
                          "detail": f"plugin hooks added or changed since {esc(previous, 12)} (commands the agent runs "
                                    "on its own events)"})
        added = sorted(set(lay["mcp_servers"]) - set(prev_lay["mcp_servers"]))
        if added:
            found.append({"check": "mcp_server_added",
                          "detail": f"MCP servers added since {esc(previous, 12)}: {', '.join(esc(a, 60) for a in added[:5])}"})
    return found, lay


def change_notes(cur: dict[str, tuple[bytes, int]], prev: dict[str, tuple[bytes, int]], previous: str) -> list[str]:
    added = [p for p in cur if p not in prev]
    removed = [p for p in prev if p not in cur]
    changed = [p for p in cur if p in prev and cur[p] != prev[p]]
    return [f"since {esc(previous, 12)}: {len(added)} files added, {len(changed)} changed, {len(removed)} removed"
            + (f" (added: {ps._paths(sorted(added))})" if added else "")]


# -- what the scripts import but the skill does not declare -------------------------------------

IMPORT_TABLE = Path(__file__).resolve().parent / "data" / "python_import_names.json"
MAX_IMPORTS = 30
_DIST_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")


def _normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def import_table() -> tuple[dict[str, str | None], frozenset[str]]:
    data = json.loads(IMPORT_TABLE.read_text(encoding="utf-8"))
    return dict(data["distributions"]), frozenset(data["no_exact"])


def _top_imports(text: str) -> set[str]:
    """Top-level modules a Python script imports (absolute imports only). The source is parsed, never
    run; a file Python cannot parse is read with the package checks' import pattern instead."""
    import ast

    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return {m.group(1).split(".")[0] for m in ps._PY_IMPORT.finditer(text)}
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            out.add(node.module.split(".")[0])
    return out


def undeclared_imports(files: dict[str, tuple[bytes, int]], lay: dict[str, Any]) -> list[str]:
    """Modules the declared Python scripts import that are neither the standard library nor part of
    the skill itself (a sibling `x.py` or package `x/`)."""
    import sys

    local = {posixpath.splitext(posixpath.basename(p))[0] for p in files if p.endswith(".py")}
    local |= {part for p in files if p.endswith(".py") for part in p.split("/")[:-1]}
    found: set[str] = set()
    for script in lay["scripts"]:
        if script["interp"] == "python":
            found |= _top_imports(files[script["path"]][0].decode("utf-8", "replace"))
    stdlib = set(sys.stdlib_module_names) | {"__future__", "__main__"}
    return sorted(m for m in found if m and m not in stdlib and m not in local and m.isidentifier())[:MAX_IMPORTS]


def resolve_imports(modules: list[str], pypi, declared: set[str]) -> tuple[list[dict[str, str]], list[str]]:
    """([{module, distribution, resolvedBy}], unresolved modules). A module resolves through the
    table kept in the repo, or to the PyPI project of exactly its name (as PyPI normalizes names)
    when PyPI's JSON API confirms that project exists; never to a guessed name. A distribution the
    skill's requirements already name is skipped."""
    table, no_exact = import_table()
    resolved: list[dict[str, str]] = []
    unresolved: list[str] = []
    for module in modules:
        if module in table:
            dist, how = table[module], "table"
        elif module in no_exact or module.lower() in no_exact:
            dist, how = None, "table"
        else:
            dist, how = None, "pypi"
            try:
                doc = pypi.json(f"https://pypi.org/pypi/{urllib.parse.quote(module)}/json")
                name = (doc.get("info") or {}).get("name") if isinstance(doc, dict) else None
                if isinstance(name, str) and _normalize(name) == _normalize(module):
                    dist = name
            except (StaticError, ValueError):
                dist = None
        if not dist or not _DIST_NAME.fullmatch(dist):
            unresolved.append(module)
        elif _normalize(dist) not in declared:
            resolved.append({"module": module, "distribution": dist, "resolvedBy": how})
    return resolved, unresolved


MAX_PYTHON_DECLARATIONS = 8
MAX_TOML = 64 * 1024


def _toml(text: str) -> dict:
    import tomllib

    try:
        doc = tomllib.loads(text)
    except (ValueError, RecursionError, MemoryError):
        return {}
    return doc if isinstance(doc, dict) else {}


def inline_requires_python(data: bytes) -> str | None:
    """`requires-python` from a script's inline metadata (PEP 723, what `uv run` reads): the comment
    block between `# /// script` and the last `# ///` of the comment lines after it, read line by line."""
    lines = data[:MAX_TOML * 4].decode("utf-8", "replace").splitlines()
    start = next((i for i, line in enumerate(lines) if line.rstrip() == "# /// script"), None)
    if start is None:
        return None
    block: list[str] = []
    for line in lines[start + 1:]:
        if line != "#" and not line.startswith("# "):
            break
        block.append(line)
    closing = max((i for i, line in enumerate(block) if line.rstrip() == "# ///"), default=None)
    if closing is None:
        return None
    text = "\n".join(line[2:] for line in block[:closing])
    value = _toml(text[:MAX_TOML]).get("requires-python")
    return value.strip() if isinstance(value, str) and value.strip() else None


def declared_python(files: dict[str, tuple[bytes, int]], lay: dict[str, Any]) -> tuple[str | None, list[str]]:
    """The CPython the skill declares it needs, and where: `[project] requires-python` of a
    pyproject.toml in its scope, and the inline metadata of each declared Python script. One venv runs
    all of them, so every one must hold: they are joined into one specifier set."""
    specs: list[str] = []
    where: list[str] = []
    for path in sorted(p for p in files if posixpath.basename(p) == "pyproject.toml" and _in_scope(p, lay["skills"])):
        project = _toml(files[path][0][:MAX_TOML].decode("utf-8", "replace")).get("project")
        value = project.get("requires-python") if isinstance(project, dict) else None
        if isinstance(value, str) and value.strip():
            specs.append(value.strip())
            where.append(path)
    for script in lay["scripts"]:
        if script["interp"] == "python":
            value = inline_requires_python(files[script["path"]][0])
            if value:
                specs.append(value)
                where.append(script["path"])
    if not specs:
        return None, []
    return ",".join(specs[:MAX_PYTHON_DECLARATIONS]), where[:MAX_PYTHON_DECLARATIONS]


def _requirement_names(files: dict[str, tuple[bytes, int]], requirements: list[str]) -> set[str]:
    names: set[str] = set()
    for path in requirements:
        for line in files.get(path, (b"", 0))[0].decode("utf-8", "replace").splitlines():
            m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", line)
            if m and not line.lstrip().startswith(("#", "-")):
                names.add(_normalize(m.group(1)))
    return names


# -- fetching -----------------------------------------------------------------------------------


def _fetch(src, url: str, result: StaticResult, subject: bool) -> bytes | None:
    try:
        return src.bytes(url)
    except StaticError as exc:
        if subject:
            result.missing_release = str(exc) == "HTTP 404"
        label = "this commit" if subject else "the previous commit"
        result.notes.append(f"the archive of {label} could not be fetched ({esc(exc)})")
        return None


def install_dir(owner: str, repo: str, path: str, files: dict[str, tuple[bytes, int]]) -> str:
    """Where an agent would have it: a single skill under ~/.claude/skills/<name>, anything else (a
    plugin, a marketplace, several skills) under ~/.claude/plugins/marketplaces/<owner>-<repo>."""
    if "SKILL.md" in files:
        name = (path.split("/")[-1] if path else repo) or repo
        return f".claude/skills/{name}"
    return f".claude/plugins/marketplaces/{owner}-{repo}"


def upload_pack_url(host: str, owner: str, repo: str) -> str:
    """The repository's git smart-HTTP endpoint (the same on GitHub, GitLab and Codeberg)."""
    return f"https://{host}/{owner}/{repo}.git/git-upload-pack"


def verify_archive(src, host: str, owner: str, repo: str, sha: str, data: bytes) -> git_objects.Verification:
    """The archive against the commit its SHA names (blackbox/git_objects.py). Raises GitError when
    the commit's objects cannot be had or do not hash to the SHA."""
    if hasattr(src, "commit_objects"):  # test mode: the local host holds the objects itself
        objects = src.commit_objects(host, owner, repo, sha)
    else:
        objects = git_objects.fetch_commit_objects(src, upload_pack_url(host, owner, repo), sha)
    try:
        archive = git_objects.archive_tree(data, git_objects.hash_for(sha))
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise git_objects.GitError(f"the archive could not be read ({type(exc).__name__})") from exc
    return git_objects.compare(objects, sha, archive)


def _words(exc: Exception, limit: int = 200) -> str:
    """An error in Stella's words, which may quote a host's refusal: printable ASCII from a fixed set."""
    text = str(exc)[:limit]
    return "".join(c if c.isascii() and (c.isalnum() or c in " ._/@+=:,;~()'#%-") else "?" for c in text)


def _verification_problem(v: git_objects.Verification) -> str | None:
    """Why an archive is not the commit's, or None when every file it holds is the commit's."""
    if v.faithful:
        return None
    parts = []
    if v.changed:
        parts.append(f"{len(v.changed)} files differ from the commit ({ps._paths(v.changed)})")
    if v.added:
        parts.append(f"{len(v.added)} files are not in the commit ({ps._paths(v.added)})")
    return (f"the archive does not match commit {v.commit[:12]} (tree {v.tree[:12]}, archive {v.archive_tree[:12]}): "
            + "; ".join(parts))


def check(name: str, version: str, previous: str | None, src=None,
          job_artifacts: list[dict] | None = None, pypi=None) -> StaticResult:
    host, owner, repo, path = parse_name(name)
    src = src or source()
    result = StaticResult("git", name, version, previous)
    url = archive_url(host, owner, repo, version)
    data = _fetch(src, url, result, True)
    if data is None:
        result.found = False
        return result
    filename = f"{owner}-{repo}-{version}.tar.gz"
    art = {"filename": filename, "url": url, "sha256": hashlib.sha256(data).hexdigest()}
    result.artifacts.append(art)
    result.mismatch = ps._job_digest_mismatch(job_artifacts, art)
    # the commit SHA is the trust anchor: the archive must be that commit's files
    try:
        verification = verify_archive(src, host, owner, repo, version, data)
    except (git_objects.GitError, StaticError) as exc:
        result.mismatch = result.mismatch or (f"the archive could not be checked against commit {version[:12]}: "
                                              f"{_words(exc)}")
        return result
    result.mismatch = result.mismatch or _verification_problem(verification)
    if result.mismatch:
        return result
    try:
        tree = read_tree(data)
    except (StaticError, tarfile.TarError, OSError, EOFError) as exc:
        result.found = False
        result.notes.append(f"the archive could not be read ({esc(exc)})")
        return result
    files = _under(tree, path)
    if not files:
        result.found = False
        result.missing_release = True
        result.notes.append(f"the commit has no files under {esc(path)}")
        return result
    result.payload = data
    left_out = verification.missing + verification.submodules
    prev_files = None
    if previous:
        prev_data = _fetch(src, archive_url(host, owner, repo, previous), result, False)
        result.previous_found = prev_data is not None
        if prev_data is not None:
            try:
                problem = _verification_problem(verify_archive(src, host, owner, repo, previous, prev_data))
            except (git_objects.GitError, StaticError) as exc:
                problem = f"it could not be checked against commit {previous[:12]} ({_words(exc)})"
            if problem:
                result.notes.append(f"the previous archive was not used for the change-based checks: {problem}")
            else:
                try:
                    prev_files = _under(read_tree(prev_data), path)
                except (StaticError, tarfile.TarError, OSError, EOFError) as exc:
                    result.notes.append(f"the previous archive could not be read ({esc(exc)})")
    found, lay = findings(files, prev_files, previous)
    result.findings += found
    python_spec, python_where = declared_python(files, lay)
    modules = undeclared_imports(files, lay)
    added, unresolved = (resolve_imports(modules, pypi or ps.HttpSource(), _requirement_names(files, lay["requirements"]))
                         if modules else ([], []))
    if prev_files is not None:
        result.notes += change_notes(files, prev_files, previous)
    if not lay["skills"]:
        result.notes.append("no SKILL.md under the subject; its scripts and Markdown were checked as a plugin's")
    if lay["scripts_total"] > len(lay["scripts"]):
        result.notes.append(f"{lay['scripts_total']} scripts are declared; the first {len(lay['scripts'])} were run")
    if lay["skipped"]:
        result.notes.append(f"{len(lay['skipped'])} declared scripts need an interpreter the sandbox lacks "
                            f"(TypeScript, zsh, PowerShell, Ruby, Go): {ps._paths(lay['skipped'])}")
    result.extra = {
        "host": host, "owner": owner, "repo": repo, "path": path, "install_dir": install_dir(owner, repo, path, files),
        "skills": [esc(s, 120) if s else "(root)" for s in lay["skills"]][:20], "skills_total": len(lay["skills"]),
        "scripts": lay["scripts"], "requirements": lay["requirements"], "plugin": lay["plugin"],
        "hooks": sorted(esc(h, 60) for h in lay["hooks"]), "mcp_servers": [esc(s, 60) for s in lay["mcp_servers"]],
        "files": len(files),
        "undeclared": added, "unresolved_imports": [esc(m, 60) for m in unresolved],
        # the CPython its venv is made with (detonate.choose_python)
        "python": {"requires_python": python_spec, "declared_in": python_where},
        "commit": {"commit": version, "tree": verification.tree, "archive_tree": verification.archive_tree,
                   "exact": verification.matches, "left_out": [esc(p, 120) for p in left_out][:50],
                   "left_out_total": len(left_out)},
    }
    return result


# -- test mode: a local git host ----------------------------------------------------------------


def _tarball(files: dict[str, tuple[bytes, int]], top: str) -> bytes:
    import gzip

    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for rel in sorted(files):
            data, mode = files[rel]
            info = tarfile.TarInfo(f"{top}/{rel}")
            info.size, info.mtime, info.mode = len(data), 1700000000, mode
            tar.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), mtime=0)


def _fixture_files(commit_dir: Path) -> dict[str, tuple[bytes, int]]:
    files = {}
    for f in sorted(commit_dir.rglob("*")):
        if f.is_file():
            data = f.read_bytes().replace(b"\r\n", b"\n")
            files[f.relative_to(commit_dir).as_posix()] = (data, 0o755 if data.startswith(b"#!") else 0o644)
    return files


def build_test_host(src: Path, dst: Path) -> list[str]:
    """Pack `src/git/<host>/<owner>/<repo>/<sha>/` into codeload-style archives under `dst/git/`,
    with the commit and tree objects beside them. Each directory must be named by the id of the
    commit its files make (git_objects.synthetic_commit), so the fixture's SHA anchors it as a real
    one would."""
    names = []
    root = Path(src) / "git"
    if not root.is_dir():
        return names
    for commit_dir in sorted(root.glob("*/*/*/*")):
        if not commit_dir.is_dir() or not _COMMIT.fullmatch(commit_dir.name):
            continue
        host, owner, repo = commit_dir.parts[-4:-1]
        files = _fixture_files(commit_dir)
        oid, objects = git_objects.synthetic_commit(files)
        if oid != commit_dir.name:
            raise ValueError(f"fixture {commit_dir} holds commit {oid}; rename the directory to it")
        out = Path(dst) / "git" / host / owner / repo
        out.mkdir(parents=True, exist_ok=True)
        (out / f"{oid}.tar.gz").write_bytes(_tarball(files, f"{repo}-{oid}"))
        (out / f"{oid}.objects.json").write_text(json.dumps({k: [t, c.hex()] for k, (t, c) in objects.items()}),
                                                 encoding="utf-8")
        names.append(f"{host}/{owner}/{repo}")
    return sorted(set(names))


class LocalGitSource:
    """Test mode: answers the archive URLs `check` asks for, and the commit's objects, from a
    directory build_test_host wrote."""

    def __init__(self, root: Path):
        self.root = Path(root) / "git"

    def bytes(self, url: str, limit: int = ps.MAX_ARTIFACT) -> bytes:
        parts = urllib.parse.urlsplit(url)
        segs = parts.path.strip("/").split("/")
        if parts.hostname == "codeload.github.com" and len(segs) == 4 and segs[2] == "tar.gz":
            host, owner, repo, sha = "github.com", segs[0], segs[1], segs[3]
        else:
            raise StaticError("HTTP 404")
        path = self.root / host / owner / repo / f"{sha}.tar.gz"
        if ".." in segs or not _COMMIT.fullmatch(sha) or not path.is_file():
            raise StaticError("HTTP 404")
        return path.read_bytes()

    def commit_objects(self, host: str, owner: str, repo: str, sha: str) -> dict[str, tuple[str, bytes]]:
        path = self.root / host / owner / repo / f"{sha}.objects.json"
        if not _COMMIT.fullmatch(sha) or ".." in (owner, repo) or not path.is_file():
            raise git_objects.GitError("the host has no such commit")
        return {k: (t, bytes.fromhex(c)) for k, (t, c) in json.loads(path.read_text(encoding="utf-8")).items()}

    def json(self, url: str) -> Any:
        raise StaticError("HTTP 404")
