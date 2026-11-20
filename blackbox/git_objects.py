"""The commit SHA as the trust anchor for a git archive (`stella detonate --kind agent_skill`).

A git host's archive of a commit (GitHub's codeload, GitLab, Codeberg) is an export, not git
objects: nothing in it proves which commit it came from. This module ties it to the commit:

1. `fetch_commit_objects` asks the host's smart-HTTP endpoint (git protocol v2, `git-upload-pack`)
   for that one commit and its trees, without blobs (`deepen 1`, `filter blob:none`), and parses the
   packfile, resolving deltas. Every object's id is recomputed from its bytes, so the host cannot
   pass off other objects: the commit object must hash to the requested SHA, and each tree to the id
   its parent names.
2. `archive_tree` computes the git tree id of the archive's contents as git would: a blob per file
   (mode 100755 when executable, else 100644), a link as mode 120000 with its target as content, a
   tree per directory with git's entry order.
3. `compare` checks the archive's root tree against the commit's. When they differ it walks both:
   a file whose content or mode differs, or a file the commit does not have, is a mismatch; a file
   of the commit that the archive lacks (an export-ignore path, a submodule) is listed, since the
   archive is then a faithful subset of the commit.

Standard library only. Everything read here is untrusted data and is bounded: pack size, object
count, inflated object size, delta chain depth.
"""

from __future__ import annotations

import hashlib
import io
import tarfile
import zlib
from dataclasses import dataclass, field
from typing import Any

MAX_PACK = 256 * 1024 * 1024
MAX_OBJECTS = 500_000
MAX_OBJECT = 64 * 1024 * 1024
MAX_DELTA_DEPTH = 64
MAX_ARCHIVE_FILES = 200_000
MAX_ARCHIVE_TOTAL = 2 * 1024 * 1024 * 1024
TYPES = {1: "commit", 2: "tree", 3: "blob", 4: "tag"}
GITLINK = "160000"


class GitError(RuntimeError):
    pass


def hash_for(oid: str):
    """sha1 for a 40-hex id, sha256 for a 64-hex id."""
    return hashlib.sha1 if len(oid) == 40 else hashlib.sha256


def object_id(kind: str, data: bytes, algo=hashlib.sha1) -> str:
    return algo(f"{kind} {len(data)}\0".encode() + data).hexdigest()


# -- pkt-lines and the upload-pack request ------------------------------------------------------


def pkt(line: str | bytes) -> bytes:
    data = line.encode() if isinstance(line, str) else line
    return f"{len(data) + 4:04x}".encode() + data


def fetch_request(oid: str, filtered: bool = True) -> bytes:
    """A protocol v2 `fetch` for one commit and its trees: depth 1, no blobs, no thin pack."""
    body = pkt("command=fetch\n")
    if len(oid) == 64:
        body += pkt("object-format=sha256\n")
    body += b"0001" + pkt("no-progress\n") + pkt("ofs-delta\n") + pkt("deepen 1\n")
    if filtered:
        body += pkt("filter blob:none\n")
    return body + pkt(f"want {oid}\n") + pkt("done\n") + b"0000"


def read_response(data: bytes) -> bytes:
    """The packfile carried by a protocol v2 fetch response (side band 1); errors raise."""
    pos, pack, section = 0, bytearray(), None
    while pos + 4 <= len(data):
        try:
            length = int(data[pos:pos + 4], 16)
        except ValueError as exc:
            raise GitError("the host's answer is not git protocol") from exc
        if length in (0, 1, 2):  # flush, delimiter, response end
            pos += 4
            continue
        if length < 4 or pos + length > len(data):
            raise GitError("a truncated git protocol line")
        payload = data[pos + 4:pos + length]
        pos += length
        if section == "packfile":
            band = payload[:1]
            if band == b"\x01":
                pack += payload[1:]
                if len(pack) > MAX_PACK:
                    raise GitError("the pack is over the size limit")
            elif band == b"\x03":
                raise GitError("the host refused: " + payload[1:200].decode("utf-8", "replace").strip())
            continue
        text = payload.decode("utf-8", "replace").strip()
        if text in ("shallow-info", "acknowledgments", "wanted-refs", "packfile-uris", "packfile"):
            section = text
        elif text.startswith("ERR "):
            raise GitError("the host refused: " + text[4:200])
    if not pack:
        raise GitError("the host sent no packfile")
    return bytes(pack)


def fetch_commit_objects(source, url: str, oid: str) -> dict[str, tuple[str, bytes]]:
    """{object id: (type, content)} for `oid` and its trees, from the host at `url` (the repository's
    `.../git-upload-pack`). `source.post(url, body, headers, limit)` makes the request. Retried
    without the blob filter when the host does not support it."""
    headers = {"Content-Type": "application/x-git-upload-pack-request", "Accept": "application/x-git-upload-pack-result",
               "Git-Protocol": "version=2", "User-Agent": "git/2.47.0"}
    last: Exception | None = None
    for filtered in (True, False):
        try:
            answer = source.post(url, fetch_request(oid, filtered), headers, MAX_PACK)
            objects = parse_pack(read_response(answer), hash_for(oid))
        except GitError as exc:
            last = exc
            continue
        if oid in objects:
            return objects
        last = GitError("the host's pack does not hold the commit")
    raise last or GitError("the commit could not be fetched")


# -- packfiles ----------------------------------------------------------------------------------


def _inflate(buf: memoryview, pos: int) -> tuple[bytes, int]:
    d = zlib.decompressobj()
    out = bytearray()
    while not d.eof:
        chunk = buf[pos:pos + 65536]
        if not chunk:
            raise GitError("a truncated object in the pack")
        out += d.decompress(chunk, MAX_OBJECT + 1 - len(out))
        if d.unconsumed_tail:
            raise GitError("an object over the size limit")
        pos += len(chunk)
    return bytes(out), pos - len(d.unused_data)


def _varint(data: bytes, pos: int) -> tuple[int, int]:
    value, shift = 0, 0
    while True:
        if pos >= len(data):
            raise GitError("a truncated delta")
        c = data[pos]
        pos += 1
        value |= (c & 0x7F) << shift
        shift += 7
        if not c & 0x80:
            return value, pos


def apply_delta(base: bytes, delta: bytes) -> bytes:
    src_size, pos = _varint(delta, 0)
    dst_size, pos = _varint(delta, pos)
    if src_size != len(base) or dst_size > MAX_OBJECT:
        raise GitError("a delta that does not fit its base")
    out = bytearray()
    while pos < len(delta):
        op = delta[pos]
        pos += 1
        if op & 0x80:
            offset = size = 0
            for i in range(4):
                if op & (1 << i):
                    offset |= delta[pos] << (8 * i)
                    pos += 1
            for i in range(3):
                if op & (1 << (4 + i)):
                    size |= delta[pos] << (8 * i)
                    pos += 1
            size = size or 0x10000
            if offset + size > len(base):
                raise GitError("a delta copies past its base")
            out += base[offset:offset + size]
        elif op:
            out += delta[pos:pos + op]
            pos += op
        else:
            raise GitError("a delta with a reserved instruction")
    if len(out) != dst_size:
        raise GitError("a delta of the wrong size")
    return bytes(out)


def parse_pack(pack: bytes, algo=hashlib.sha1) -> dict[str, tuple[str, bytes]]:
    """Every object of a packfile with its id recomputed from its content."""
    width = algo().digest_size
    if len(pack) < 12 + width or pack[:4] != b"PACK" or int.from_bytes(pack[4:8], "big") not in (2, 3):
        raise GitError("not a git packfile")
    if algo(pack[:-width]).digest() != pack[-width:]:
        raise GitError("the packfile's checksum does not match")
    count = int.from_bytes(pack[8:12], "big")
    if count > MAX_OBJECTS:
        raise GitError("too many objects in the pack")
    buf = memoryview(pack)
    pos = 12
    raw: dict[int, tuple[int, Any, bytes]] = {}  # offset -> (type, base offset or id, data)
    order: list[int] = []
    for _ in range(count):
        start = pos
        c = pack[pos]
        pos += 1
        kind, shift = (c >> 4) & 7, 4
        while c & 0x80:
            c = pack[pos]
            pos += 1
            shift += 7
        base: Any = None
        if kind == 6:
            c = pack[pos]
            pos += 1
            offset = c & 0x7F
            while c & 0x80:
                c = pack[pos]
                pos += 1
                offset = ((offset + 1) << 7) | (c & 0x7F)
            base = start - offset
        elif kind == 7:
            base = pack[pos:pos + width].hex()
            pos += width
        elif kind not in TYPES:
            raise GitError("an unknown object type in the pack")
        data, pos = _inflate(buf, pos)
        raw[start] = (kind, base, data)
        order.append(start)
    objects: dict[str, tuple[str, bytes]] = {}
    resolved: dict[int, tuple[str, bytes]] = {}

    def resolve(offset: int, depth: int = 0) -> tuple[str, bytes]:
        if offset in resolved:
            return resolved[offset]
        if depth > MAX_DELTA_DEPTH or offset not in raw:
            raise GitError("a delta chain that cannot be resolved")
        kind, base, data = raw[offset]
        if kind in TYPES:
            result = (TYPES[kind], data)
        elif kind == 6:
            base_kind, base_data = resolve(base, depth + 1)
            result = (base_kind, apply_delta(base_data, data))
        else:
            if base not in objects:
                raise GitError("a delta against an object outside the pack")
            base_kind, base_data = objects[base]
            result = (base_kind, apply_delta(base_data, data))
        resolved[offset] = result
        objects[object_id(result[0], result[1], algo)] = result
        return result

    for offset in order:
        if raw[offset][0] != 7:
            resolve(offset)
    pending = [offset for offset in order if raw[offset][0] == 7]
    while pending:  # a delta by id may name a base that is itself such a delta, in any order
        waiting = [offset for offset in pending if raw[offset][1] not in objects]
        if len(waiting) == len(pending):
            raise GitError("a delta against an object outside the pack")
        for offset in pending:
            if raw[offset][1] in objects:
                resolve(offset)
        pending = waiting
    return objects


# -- commits and trees --------------------------------------------------------------------------


def commit_tree(content: bytes) -> str:
    first = content.split(b"\n", 1)[0]
    if not first.startswith(b"tree "):
        raise GitError("not a commit object")
    return first[5:].decode("ascii", "replace")


def tree_entries(content: bytes, width: int = 20) -> list[tuple[str, str, str]]:
    """[(mode, name, id)] of a tree object."""
    out, pos = [], 0
    while pos < len(content):
        space = content.index(b" ", pos)
        nul = content.index(b"\0", space)
        mode = content[pos:space].decode("ascii", "replace")
        name = content[space + 1:nul].decode("utf-8", "surrogateescape")
        out.append((mode, name, content[nul + 1:nul + 1 + width].hex()))
        pos = nul + 1 + width
    return out


def tree_bytes(entries: list[tuple[str, str, str]]) -> bytes:
    """A tree object from (mode, name, id) entries, in git's order (a tree sorts as name + '/')."""
    def key(entry):
        mode, name, _ = entry
        raw = name.encode("utf-8", "surrogateescape")
        return raw + b"/" if mode == "40000" else raw

    return b"".join(f"{mode} ".encode() + name.encode("utf-8", "surrogateescape") + b"\0" + bytes.fromhex(oid)
                    for mode, name, oid in sorted(entries, key=key))


def flatten(objects: dict[str, tuple[str, bytes]], tree_id: str, width: int = 20,
            prefix: str = "") -> dict[str, tuple[str, str]]:
    """{path: (mode, id)} of every file, link and submodule under a tree of the pack."""
    out: dict[str, tuple[str, str]] = {}
    stack = [(tree_id, prefix)]
    while stack:
        oid, base = stack.pop()
        if oid not in objects or objects[oid][0] != "tree":
            raise GitError("a tree of the commit is missing from the pack")
        for mode, name, child in tree_entries(objects[oid][1], width):
            path = f"{base}{name}"
            if mode == "40000":
                stack.append((child, path + "/"))
            else:
                out[path] = (mode, child)
            if len(out) > MAX_ARCHIVE_FILES:
                raise GitError("the commit has too many files")
    return out


# -- the archive --------------------------------------------------------------------------------


@dataclass
class ArchiveTree:
    root: str
    files: dict[str, tuple[str, str]] = field(default_factory=dict)  # path -> (mode, blob id)
    skipped: list[str] = field(default_factory=list)  # entries git has no object for (devices, hard links)


def archive_tree(data: bytes, algo=hashlib.sha1) -> ArchiveTree:
    """The git tree of an archive's contents, below its single top directory."""
    files: dict[str, tuple[str, str]] = {}
    skipped: list[str] = []
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
        for member in tar:
            parts = [p for p in member.name.split("/") if p not in ("", ".")]
            if len(parts) < 2 or member.isdir():
                continue
            if ".." in parts:
                raise GitError("an archive path that climbs out")
            path = "/".join(parts[1:])
            if member.issym():
                target = member.linkname.encode("utf-8", "surrogateescape")
                files[path] = ("120000", object_id("blob", target, algo))
            elif member.isfile():
                total += member.size
                if member.size > MAX_ARCHIVE_TOTAL or total > MAX_ARCHIVE_TOTAL:
                    raise GitError("the archive is too large to hash")
                digest = algo(f"blob {member.size}\0".encode())
                fh = tar.extractfile(member)
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    digest.update(chunk)
                files[path] = ("100755" if member.mode & 0o100 else "100644", digest.hexdigest())
            else:
                skipped.append(path)
            if len(files) > MAX_ARCHIVE_FILES:
                raise GitError("the archive has too many files")
    return ArchiveTree(build_tree(files, algo), files, skipped)


def build_tree(files: dict[str, tuple[str, str]], algo=hashlib.sha1,
               objects: dict[str, tuple[str, bytes]] | None = None) -> str:
    """The root tree id of {path: (mode, id)}; with `objects`, each tree object is also stored there."""
    root: dict[str, Any] = {}
    for path, entry in files.items():
        node = root
        parts = path.split("/")
        for part in parts[:-1]:
            child = node.setdefault(part, {})
            if not isinstance(child, dict):
                raise GitError("a path is both a file and a directory")
            node = child
        node[parts[-1]] = entry

    def tree_id(node: dict[str, Any]) -> str:
        entries = []
        for name, value in node.items():
            if isinstance(value, dict):
                entries.append(("40000", name, tree_id(value)))
            else:
                entries.append((value[0], name, value[1]))
        content = tree_bytes(entries)
        oid = object_id("tree", content, algo)
        if objects is not None:
            objects[oid] = ("tree", content)
        return oid

    return tree_id(root)


def synthetic_commit(files: dict[str, tuple[bytes, int]], message: str = "Stella quarantine test commit"
                     ) -> tuple[str, dict[str, tuple[str, bytes]]]:
    """A commit of {path: (content, mode)} with a fixed author and date, as git would write it:
    (commit id, its commit and tree objects). For test fixtures, whose directories are named by it."""
    objects: dict[str, tuple[str, bytes]] = {}
    blobs = {path: ("100755" if mode & 0o100 else "100644", object_id("blob", data)) for path, (data, mode) in files.items()}
    tree = build_tree(blobs, objects=objects)
    who = "Stella Quarantine Test <test@stella-quarantine-test.invalid> 1700000000 +0000"
    content = f"tree {tree}\nauthor {who}\ncommitter {who}\n\n{message}\n".encode()
    oid = object_id("commit", content)
    objects[oid] = ("commit", content)
    return oid, objects


# -- the check ----------------------------------------------------------------------------------


@dataclass
class Verification:
    commit: str
    tree: str
    archive_tree: str
    matches: bool  # the archive is the commit's tree exactly
    changed: list[str] = field(default_factory=list)  # in both, other content or mode
    added: list[str] = field(default_factory=list)  # in the archive only
    missing: list[str] = field(default_factory=list)  # in the commit only (export-ignore paths)
    submodules: list[str] = field(default_factory=list)  # in the commit only, as gitlinks

    @property
    def faithful(self) -> bool:
        """Every file in the archive is the commit's (it may hold fewer)."""
        return self.matches or not (self.changed or self.added)


def compare(objects: dict[str, tuple[str, bytes]], commit: str, archive: ArchiveTree) -> Verification:
    algo = hash_for(commit)
    width = algo().digest_size
    if commit not in objects or objects[commit][0] != "commit":
        raise GitError("the commit is not among the objects the host sent")
    kind, content = objects[commit]
    if object_id(kind, content, algo) != commit:
        raise GitError("the commit object does not hash to its id")
    tree = commit_tree(content)
    result = Verification(commit, tree, archive.root, archive.root == tree)
    if result.matches:
        return result
    expected = flatten(objects, tree, width)
    for path, entry in sorted(archive.files.items()):
        if path not in expected:
            result.added.append(path)
        elif expected[path] != entry:
            result.changed.append(path)
    for path, (mode, _) in sorted(expected.items()):
        if path not in archive.files:
            (result.submodules if mode == GITLINK else result.missing).append(path)
    return result
