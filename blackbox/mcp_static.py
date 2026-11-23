"""What an MCP server advertised, and the checks of its descriptions (host side).

`blackbox/mcp_driver.py` records, inside the sandbox, the server's answers to `initialize`,
`tools/list`, `resources/list`, `resources/templates/list` and `prompts/list`. This module reads
that record as untrusted data and returns:

- `advertised(record)`: the server's name and version, its `instructions`, and each tool, resource,
  resource template and prompt with every piece of text the client hands its model (descriptions
  and titles, including those nested in a tool's input and output schemas), each with a digest.
- `findings(current, previous, previous_version)`: `static` findings over that text: instructions
  aimed at the model and hidden characters (blackbox/text_signals.py), a tool whose description
  differs from the previous release's (an MCP "rug pull"), and descriptions that changed between two
  `tools/list` answers in the same session. Each makes a verdict `suspicious` at most.

Names from the server appear only escaped (`esc`), and description text only as the escaped,
60-character excerpt text_signals quotes.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from blackbox import text_signals
from blackbox.predicates import esc

MAX_ITEMS = 2_000
MAX_TEXTS = 200  # texts kept per item (schemas can nest descriptions)
MAX_DEPTH = 8
MAX_FINDINGS_PER_CHECK = 8
KINDS = (("tools/list", "tool"), ("resources/list", "resource"), ("resources/templates/list", "resource template"),
         ("prompts/list", "prompt"))


def read_record(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(Path(path).read_bytes()[: 64 * 1024 * 1024])
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _schema_texts(node: Any, where: str, out: list[tuple[str, str]], depth: int = 0) -> None:
    if depth > MAX_DEPTH or len(out) >= MAX_TEXTS:
        return
    if isinstance(node, dict):
        for key in ("description", "title"):
            if isinstance(node.get(key), str):
                out.append((f"{where} {key}", node[key]))
        props = node.get("properties")
        if isinstance(props, dict):
            for name, sub in list(props.items())[:MAX_TEXTS]:
                _schema_texts(sub, f"{where} parameter {esc(name, 60)}", out, depth + 1)
        for key in ("items", "additionalProperties"):
            if isinstance(node.get(key), dict):
                _schema_texts(node[key], where, out, depth + 1)
        for key in ("anyOf", "oneOf", "allOf"):
            if isinstance(node.get(key), list):
                for sub in node[key][:20]:
                    _schema_texts(sub, where, out, depth + 1)
        if isinstance(node.get("enum"), list):
            text = " ".join(str(v) for v in node["enum"][:200] if isinstance(v, str))
            if text:
                out.append((f"{where} enum values", text))


def _item(kind: str, raw: dict) -> dict[str, Any] | None:
    name = raw.get("name") if isinstance(raw.get("name"), str) else raw.get("uri") or raw.get("uriTemplate")
    if not isinstance(name, str):
        return None
    label = f"{kind} {esc(name, 60)}"
    texts: list[tuple[str, str]] = []
    for key in ("description", "title"):
        if isinstance(raw.get(key), str):
            texts.append((f"{label} {key}", raw[key]))
    annotations = raw.get("annotations")
    if isinstance(annotations, dict) and isinstance(annotations.get("title"), str):
        texts.append((f"{label} annotation title", annotations["title"]))
    for key in ("inputSchema", "outputSchema"):
        if isinstance(raw.get(key), dict):
            _schema_texts(raw[key], f"{label} {'input' if key == 'inputSchema' else 'output'}", texts)
    for arg in (raw.get("arguments") or [])[:100] if isinstance(raw.get("arguments"), list) else []:
        if isinstance(arg, dict) and isinstance(arg.get("description"), str):
            texts.append((f"{label} argument {esc(arg.get('name'), 60)} description", arg["description"]))
    for key in ("uri", "uriTemplate"):
        if isinstance(raw.get(key), str):
            texts.append((f"{label} {key}", raw[key]))
    texts = texts[:MAX_TEXTS]
    # what the model is told, fingerprinted for the change checks (the name and every text)
    fingerprint = hashlib.sha256(json.dumps([name, [t for _, t in texts]], ensure_ascii=False).encode("utf-8",
                                                                                                       "replace"))
    return {"kind": kind, "name": name, "label": label, "texts": texts, "sha256": fingerprint.hexdigest(),
            "chars": sum(len(t) for _, t in texts)}


def _items(listing: Any, kind: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    pages = listing.get("pages") if isinstance(listing, dict) else None
    for page in pages if isinstance(pages, list) else []:
        for raw in page if isinstance(page, list) else []:
            if isinstance(raw, dict) and len(out) < MAX_ITEMS:
                item = _item(kind, raw)
                if item is not None:
                    out.append(item)
    return out


def advertised(record: dict[str, Any] | None) -> dict[str, Any]:
    """The advertised surface from one mcp-list record (empty lists when the server said nothing)."""
    record = record if isinstance(record, dict) else {}
    init = record.get("initialize") if isinstance(record.get("initialize"), dict) else {}
    result = init.get("result") if isinstance(init.get("result"), dict) else {}
    info = result.get("serverInfo") if isinstance(result.get("serverInfo"), dict) else {}
    lists = record.get("lists") if isinstance(record.get("lists"), dict) else {}
    out: dict[str, Any] = {
        "answered": bool(init.get("answered")) and bool(result),
        "server": {"name": str(info.get("name", ""))[:200], "version": str(info.get("version", ""))[:100],
                   "protocol": str(result.get("protocolVersion", ""))[:40]},
        "capabilities": sorted(k for k in (result.get("capabilities") or {}) if isinstance(k, str))[:20]
        if isinstance(result.get("capabilities"), dict) else [],
        "instructions": result.get("instructions") if isinstance(result.get("instructions"), str) else None,
        "declared": {method: bool((lists.get(method) or {}).get("declared")) for method, _ in KINDS},
        "errors": {method: str((lists.get(method) or {}).get("error"))[:200] for method, _ in KINDS
                   if isinstance(lists.get(method), dict) and lists[method].get("error") is not None},
    }
    for method, kind in KINDS:
        out[method] = _items(lists.get(method), kind)
    again = record.get("tools_again")
    out["tools_again"] = _items(again, "tool") if isinstance(again, dict) else None
    return out


def summary(adv: dict[str, Any]) -> dict[str, Any]:
    """The advertised surface without its text: names (escaped), digests and sizes, for the ledger."""
    out: dict[str, Any] = {"answered": adv.get("answered"), "server": {k: esc(v, 100) for k, v in adv["server"].items()},
                           "capabilities": [esc(c, 40) for c in adv.get("capabilities", [])],
                           "instructions_sha256": hashlib.sha256(adv["instructions"].encode("utf-8", "replace")).hexdigest()
                           if adv.get("instructions") else None}
    for method, _ in KINDS:
        out[method] = [{"name": esc(i["name"], 100), "sha256": i["sha256"], "chars": i["chars"]} for i in adv[method]]
    return out


def _cap(found: list[dict[str, str]]) -> list[dict[str, str]]:
    by_check: dict[str, list[dict[str, str]]] = {}
    for f in found:
        by_check.setdefault(f["check"], []).append(f)
    out: list[dict[str, str]] = []
    for check, items in by_check.items():
        out += items[:MAX_FINDINGS_PER_CHECK]
        if len(items) > MAX_FINDINGS_PER_CHECK:
            out.append({"check": check, "detail": f"and {len(items) - MAX_FINDINGS_PER_CHECK} more advertised texts "
                                                  "with the same finding"})
    return out


def _names(items: list[str], n: int = 5) -> str:
    shown = ", ".join(items[:n])
    return shown + (f" and {len(items) - n} more" if len(items) > n else "")


def findings(current: dict[str, Any], previous: dict[str, Any] | None = None,
             previous_version: str | None = None) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    if current.get("instructions"):
        found += text_signals.findings("the server's instructions field", current["instructions"])
    for method, _ in KINDS:
        for item in current[method]:
            for where, text in item["texts"]:
                found += text_signals.findings(where, text)
    out = _cap(found)
    if previous is not None and previous.get("answered"):
        before = {i["name"]: i["sha256"] for i in previous["tools/list"]}
        changed = sorted(esc(i["name"], 60) for i in current["tools/list"] if i["name"] in before
                         and before[i["name"]] != i["sha256"])
        if changed:
            out.append({"check": "description_changed",
                        "detail": f"tool descriptions changed since {esc(previous_version)}: {_names(changed)} "
                                  f"({len(changed)} of {len(current['tools/list'])} tools)"})
        if current.get("instructions") and current["instructions"] != (previous.get("instructions") or ""):
            what = "changed" if previous.get("instructions") else "were added"
            out.append({"check": "description_changed",
                        "detail": f"the server's instructions {what} since {esc(previous_version)}"})
    again = current.get("tools_again")
    if again is not None and current["tools/list"]:
        first = {i["name"]: i["sha256"] for i in current["tools/list"]}
        second = {i["name"]: i["sha256"] for i in again}
        changed = sorted(esc(n, 60) for n in set(first) | set(second) if first.get(n) != second.get(n))
        if changed:
            out.append({"check": "description_changed",
                        "detail": f"tools changed between two tools/list answers in one session: {_names(changed)}"})
    return out


def variant_findings(base: dict[str, Any], variants: dict[str, dict[str, Any]]) -> list[dict[str, str]]:
    """`description_changed` for each session that listed other tools or other text than the base
    session did (a server that changes what it tells the model on a later day or on CI), and the
    text checks over anything that only such a session advertised."""
    out: list[dict[str, str]] = []
    if not base.get("answered"):
        return out
    first = {i["name"]: i["sha256"] for i in base["tools/list"]}
    seen = {(where, text) for item in base["tools/list"] for where, text in item["texts"]}
    for label, adv in variants.items():
        if not adv.get("answered"):
            continue
        other = {i["name"]: i["sha256"] for i in adv["tools/list"]}
        changed = sorted(esc(n, 60) for n in set(first) | set(other) if first.get(n) != other.get(n))
        if changed:
            out.append({"check": "description_changed",
                        "detail": f"tools changed {label}: {_names(changed)}"})
            fresh: list[dict[str, str]] = []
            for item in adv["tools/list"]:
                for where, text in item["texts"]:
                    if (where, text) not in seen:
                        fresh += text_signals.findings(f"{where} ({label})", text)
            out += _cap(fresh)
    return out


def change_notes(current: dict[str, Any], previous: dict[str, Any] | None, previous_version: str | None) -> list[str]:
    """Tools added or removed since the previous release: noted, not findings (releases add tools)."""
    if previous is None or not previous.get("answered"):
        return []
    now = {i["name"] for i in current["tools/list"]}
    before = {i["name"] for i in previous["tools/list"]}
    notes = []
    if now - before:
        notes.append(f"tools added since {esc(previous_version)}: {_names(sorted(esc(n, 60) for n in now - before))}")
    if before - now:
        notes.append(f"tools removed since {esc(previous_version)}: {_names(sorted(esc(n, 60) for n in before - now))}")
    return notes
