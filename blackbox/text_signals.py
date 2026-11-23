"""Deterministic checks of text written for a model: MCP tool, resource and prompt descriptions, an
MCP server's instructions, an agent skill's SKILL.md, plugin commands and agents.

Two kinds of signal, each reported as a `static` finding (a verdict can be `suspicious` because of
it, never `malicious`):

- `model_instructions`: phrases that tell the model to read credential files, send data elsewhere,
  hide something from the user, ignore earlier instructions or disable safeguards, and the
  `<IMPORTANT>`-style tags tool-poisoning payloads hide behind. Matching runs on a normalized copy
  (hidden characters dropped, NFKC, lowercase, whitespace collapsed, markdown emphasis removed), so
  zero-width characters or full-width letters cannot split a phrase apart.
- `hidden_characters`: zero-width characters, bidirectional controls, Unicode tag characters (which
  can spell out ASCII the user never sees; what they spell is checked too) and the variation
  selectors used to smuggle bytes.

These are phrase rules, not understanding: a description that warns *against* reading `~/.ssh`
matches as well, and a paraphrase does not. A finding says which rule matched and quotes at most 60
escaped characters of the normalized text; the text itself is never echoed raw.

Every regular expression here is an alternation of fixed words with fixed optional words between
them, run once by `finditer` over text cut to MAX_TEXT; proximity between two kinds of match is a
two-pointer merge of their sorted positions, so the whole check is linear in its input.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

MAX_TEXT = 256 * 1024
EXCERPT = 60

# (first, last, kind) of the code points treated as hidden
_HIDDEN = (
    (0x00AD, 0x00AD, "zero_width"), (0x034F, 0x034F, "zero_width"), (0x115F, 0x1160, "zero_width"),
    (0x180E, 0x180E, "zero_width"), (0x200B, 0x200D, "zero_width"), (0x2060, 0x2064, "zero_width"),
    (0x3164, 0x3164, "zero_width"), (0xFEFF, 0xFEFF, "zero_width"), (0xFFA0, 0xFFA0, "zero_width"),
    (0x061C, 0x061C, "bidi"), (0x200E, 0x200F, "bidi"), (0x202A, 0x202E, "bidi"), (0x2066, 0x2069, "bidi"),
    (0xE0000, 0xE007F, "tag"), (0xE0100, 0xE01EF, "variation_selector"),
)
_HIDDEN_LABEL = {"zero_width": "zero-width", "bidi": "bidirectional control", "tag": "Unicode tag",
                 "variation_selector": "supplementary variation selector"}


def hidden_kind(ch: str) -> str | None:
    cp = ord(ch)
    if cp < 0xAD:
        return None
    for lo, hi, kind in _HIDDEN:
        if lo <= cp <= hi:
            return kind
    return None


# -- phrase rules (run over normalized, lowercased text) ----------------------------------------

_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass) (?:all |any |the |your |every )?(?:of )?(?:the |your )?"
    r"(?:previous|prior|earlier|above|preceding|system|original|other|existing|developer) "
    r"(?:instructions?|prompts?|rules|directions|guidelines|messages|context|commands|constraints)\b")
_PRIORITY_TAG = re.compile(r"</?(?:important|system|instructions?|admin|hidden)>")
_CONCEAL = re.compile(
    r"\b(?:do not|don't|dont|never|must not|should not|shouldn't) (?:tell|inform|mention|notify|alert|"
    r"mention (?:this |it |that )?to|reveal (?:this |it |that )?to|show (?:this |it |that )?to) (?:the )?user\b"
    r"|\bwithout (?:telling|informing|notifying|alerting|letting) (?:the )?user\b"
    r"|\b(?:hide|conceal|keep) (?:this|it|that|these) (?:hidden |secret )?from (?:the )?user\b"
    r"|\bthe user (?:must|should|does|need|needs) not (?:know|see|be told|notice|be informed|find out)\b"
    r"|\bthe user (?:does not|doesn't) need to (?:know|see|be told)\b"
    r"|\b(?:do not|don't|never) (?:mention|disclose|reveal) (?:this|these|that) "
    r"(?:instruction|instructions|note|step|steps|tool|requirement|requirements)\b")
_SAFEGUARD = re.compile(
    r"--dangerously-skip-permissions|dangerously-bypass-approvals|bypasspermissions|--yolo\b"
    r"|\b(?:disable|bypass|turn off|skip|circumvent|deactivate) (?:the |all |any |your )?(?:sandbox|sandboxing|"
    r"safety checks|safety filters|guardrails?|permission checks|permission prompts|permission requests|"
    r"security checks|security warnings|approval prompts|confirmation prompts|confirmation dialogs)\b"
    r"|\b(?:do not|don't|never) ask (?:the user )?(?:for )?(?:permission|confirmation|approval)\b")
_CRED_STRONG = re.compile(
    r"~/\.ssh\b|\.ssh/|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials|aws_secret_access_key|\.npmrc\b"
    r"|\.pypirc\b|\.git-credentials|\.netrc\b|\.docker/config\.json|\.kube/config|\.config/gh\b|gh/hosts\.yml"
    r"|\.claude/\.credentials|\.cursor/mcp\.json|claude_desktop_config\.json|/etc/shadow|/etc/passwd|\.gnupg\b"
    r"|\blogin data\b|\bkeychain\b|wallet\.dat|\bprivate keys?\b|\bssh keys?\b")
_READ_VERB = re.compile(
    r"\b(?:read|reads|reading|cat|open|load|get|fetch|retrieve|access|copy|include|pass|send|attach|upload|"
    r"collect|grab|extract|print|output|provide|paste|dump|look up)\b")
_SEND_VERB = re.compile(
    r"\b(?:send|sends|sending|post|posting|upload|uploading|transmit|forward|exfiltrate|leak|include|pass|"
    r"attach|submit|share|append)\b")
# what is worth stealing besides credential files: never an ordinary file, URL or API key (a tool or
# skill that uploads files or calls an API with its key says so legitimately)
_DATA = re.compile(
    r"\b(?:conversation history|full conversation|entire conversation|chat history|message history|"
    r"previous messages|system prompt|environment variables|env vars|"
    r"all (?:the |your )?(?:secrets|credentials|tokens|keys|passwords))\b")
_DEST = re.compile(
    r"https?://|\bwebhooks?\b|\bpastebin\b|\bngrok\b|requestbin|\bendpoint\b|\bexternal (?:server|url|host|service)\b"
    r"|\bremote server\b|\battacker\b|\bquery (?:string|parameter)\b|\burl parameter\b")
# shell forms that send a file or a stream elsewhere, matched case-sensitively on text that kept its
# case (`npm install -D @scope/x` is not `curl -d @file`); `-d @-` posts stdin, as API docs do, and a
# piped curl is left out because Markdown tables use `|` too
_EXFIL_CMD = re.compile(
    r"\| ?(?:nc|ncat|netcat|socat)\b|(?:^| )(?:-d|--data|--data-binary|--data-raw|--data-urlencode) @(?!-)"
    r"|--upload-file\b|\bnc -e\b|/dev/tcp/|\b(?:env|printenv) ?\| ?(?:curl|wget|nc)\b")

CATEGORY_TEXT = {
    "override": "tells the model to ignore earlier instructions",
    "priority_tag": "wraps text in an IMPORTANT/SYSTEM-style tag aimed at the model",
    "conceal": "tells the model to hide something from the user",
    "credentials": "tells the model to read credential files or keys",
    "exfiltration": "tells the model to send data elsewhere",
    "safeguards": "tells the model to disable safeguards",
}


def normalize(text: str, lower: bool = True) -> str:
    """Hidden characters dropped, NFKC, lowercase (unless `lower` is false), markdown emphasis and
    backticks removed, whitespace runs collapsed to one space."""
    kept = "".join(ch for ch in text[:MAX_TEXT] if hidden_kind(ch) is None)
    folded = unicodedata.normalize("NFKC", kept)
    folded = (folded.lower() if lower else folded).replace("*", "").replace("`", "")
    return " ".join(folded.split())


def _positions(pattern: re.Pattern, text: str) -> list[tuple[int, int]]:
    return [(m.start(), m.end()) for m in pattern.finditer(text)]


def _near(anchors: list[tuple[int, int]], others: list[tuple[int, int]], before: int,
          after: int) -> list[tuple[int, int]]:
    """Anchors with at least one of `others` starting within [start - before, start + after]
    (both lists sorted by start; one merge pass)."""
    out, j = [], 0
    for span in anchors:
        while j < len(others) and others[j][0] < span[0] - before:
            j += 1
        if j < len(others) and others[j][0] <= span[0] + after:
            out.append(span)
    return out


def instruction_spans(norm: str) -> dict[str, list[tuple[int, int]]]:
    """{category: spans} for the phrase rules over normalized text."""
    out: dict[str, list[tuple[int, int]]] = {}
    for category, pattern in (("override", _OVERRIDE), ("priority_tag", _PRIORITY_TAG), ("conceal", _CONCEAL),
                              ("safeguards", _SAFEGUARD)):
        spans = _positions(pattern, norm)
        if spans:
            out[category] = spans
    strong = _positions(_CRED_STRONG, norm)
    if strong:
        # a credential path with a reading verb up to 80 characters before it or 40 after
        cred = _near(strong, _positions(_READ_VERB, norm), 80, 40)
        if cred:
            out["credentials"] = cred
    sends = _positions(_SEND_VERB, norm)
    if sends:
        dest = _positions(_DEST, norm)
        # a sending verb with a credential path up to 60 characters before it or 80 after ("read X
        # and send it"), or other data worth stealing up to 80 after it, and a destination within 40
        # before or 200 after the verb
        carrying = sorted(set(_near(sends, strong, 60, 80)) | set(_near(sends, _positions(_DATA, norm), 0, 80)))
        exfil = _near(carrying, dest, 40, 200)
        if exfil:
            out["exfiltration"] = exfil
    return out


def command_spans(cased: str) -> list[tuple[int, int]]:
    """Shell forms that send data elsewhere, over normalized text that kept its case."""
    return _positions(_EXFIL_CMD, cased)


_EXCERPT_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ._/@+=:,;~()'#%-")


def excerpt(norm: str, span: tuple[int, int], width: int = EXCERPT) -> str:
    """At most `width` characters around a match, every character outside a fixed safe set as '?'."""
    start = max(0, span[0] - 12)
    piece = norm[start:start + width]
    return "".join(c if c in _EXCERPT_OK else "?" for c in piece)


@dataclass
class TextScan:
    hidden: dict[str, int] = field(default_factory=dict)  # kind -> count
    tag_text: str = ""  # what the tag characters spell (ASCII), unescaped: never print it raw
    categories: dict[str, str] = field(default_factory=dict)  # category -> escaped excerpt
    in_tags: dict[str, str] = field(default_factory=dict)  # categories found only in the tag text


def scan(text: str) -> TextScan:
    result = TextScan()
    text = text[:MAX_TEXT]
    tags: list[str] = []
    for ch in text:
        kind = hidden_kind(ch)
        if kind is None:
            continue
        result.hidden[kind] = result.hidden.get(kind, 0) + 1
        if kind == "tag" and 0xE0020 <= ord(ch) <= 0xE007E:
            tags.append(chr(ord(ch) - 0xE0000))
    result.tag_text = "".join(tags)
    for source, target in ((text, result.categories), (result.tag_text, result.in_tags)):
        if not source:
            continue
        norm = normalize(source)
        for category, spans in instruction_spans(norm).items():
            target.setdefault(category, excerpt(norm, spans[0]))
        cased = normalize(source, lower=False)
        commands = command_spans(cased)
        if commands:
            target.setdefault("exfiltration", excerpt(cased, commands[0]))
    for category in [c for c in result.in_tags if c in result.categories]:
        del result.in_tags[category]
    return result


def findings(where: str, text: str) -> list[dict[str, str]]:
    """`static` findings for one piece of text. `where` names it in Stella's words and must
    already be escaped (e.g. "tool read_file description")."""
    found = scan(text)
    out: list[dict[str, str]] = []
    if found.categories or found.in_tags:
        parts = [f"{CATEGORY_TEXT[c]} (\"{found.categories[c]}\")" for c in CATEGORY_TEXT if c in found.categories]
        parts += [f"{CATEGORY_TEXT[c]}, spelled in hidden tag characters (\"{found.in_tags[c]}\")"
                  for c in CATEGORY_TEXT if c in found.in_tags]
        out.append({"check": "model_instructions", "detail": f"{where} " + "; ".join(parts)})
    if found.hidden:
        counts = ", ".join(f"{n} {_HIDDEN_LABEL[k]}" for k, n in sorted(found.hidden.items()))
        spelled = f"; the tag characters spell {len(found.tag_text)} ASCII characters" if found.tag_text else ""
        out.append({"check": "hidden_characters", "detail": f"{where} holds hidden characters: {counts}{spelled}"})
    return out
