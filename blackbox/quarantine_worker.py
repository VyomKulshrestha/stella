"""Quarantine worker: claims releases from Darwin Cloud, detonates them, posts the verdicts.

    DARWIN_QUARANTINE_TOKEN=... stella quarantine-worker --darwin-url https://... --key keys/q --once|--loop

Darwin's worker API (bearer token, read from the environment, never argv):
- `POST /v1/quarantine/worker/claim` {"worker", "budgetSeconds"} -> 200 {"job": {...}} or 204 when there is nothing
  to do. A claim is a lease, which Darwin takes for the detonation budget the worker states (the longest one detonation
  may take) and the overhead it measures; an unanswered one is offered again once it lapses. The job names the budget it
  was leased for (`budgetSeconds`), which the detonation then keeps within. A Darwin that does not take a stated budget
  (HTTP 422) is claimed from without one. A job names `ecosystem`, `name`,
  `version`, optionally `previousVersion` and `artifacts`, and optionally `kind` ("package" when
  absent; "mcp_server", "ide_extension" or "agent_skill").
- `POST /v1/quarantine/worker/jobs/{id}/verdict` {"document", "signature", "ledger"?} -> 201
- `POST /v1/quarantine/worker/jobs/{id}/fail` {"reason"} -> 204
- `GET /v1/quarantine/keys` -> {"keys": [{"keyId", "publicKey"}]}: the verdict keys Darwin pins.

Packages only ever run inside the docker runtime: the worker refuses to claim anything when docker is
not available (checked before every claim, so a daemon that stops mid-loop never turns the queue into
failed runs), and every job goes through `blackbox.detonate.detonate`. A run that produced a signed
verdict (including `not_run`) posts the verdict; a crash before any verdict existed posts `fail`. It
refuses to start when Darwin lists the keys it pins and this worker's key is not among them: every
verdict it signed would be refused. A verdict that cannot be delivered (Darwin unreachable, or
answering 429 or 5xx) is sent again a few times; Darwin unreachable never stops a `--loop` worker.

Test mode (`--test-packages DIR`, for a drill of the whole quarantine): each job is detonated as `stella detonate
--test-packages DIR` detonates it, served from the local test registry, and only a job naming a release DIR holds (a
test subject: never published) is run; any other is failed, never run in test mode. It needs a Darwin on this machine
(a loopback URL): only a Darwin reading the same test registry can hold its releases, and a test-mode verdict never goes
to a Darwin that holds public releases.
"""

from __future__ import annotations

import base64
import gzip
import json
import os
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

TOKEN_ENV = "DARWIN_QUARANTINE_TOKEN"
MAX_LEDGER_UPLOAD = 8 * 1024 * 1024
# How often a verdict is sent before the worker gives up on delivering it, and the first pause (doubling): about a
# minute and a quarter in all, well inside the 30-minute lease Darwin gives a job, so a verdict Darwin could not take
# for a moment still lands before the job is offered to another worker.
DELIVERY_TRIES = 4
DELIVERY_PAUSE = 5.0
_JOB_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")


class WorkerError(RuntimeError):
    pass


def read_token() -> str:
    token = os.environ.get(TOKEN_ENV, "").strip()
    if not token:
        raise WorkerError(f"set ${TOKEN_ENV} to the worker token (it is never read from the command line)")
    return token


def check_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    loopback = parts.hostname in ("localhost", "127.0.0.1", "::1")
    if parts.scheme != "https" and not (parts.scheme == "http" and loopback):
        raise WorkerError("the Darwin URL must be https (plain http only for localhost)")
    return url.rstrip("/")


def _http_why(status: int, body: bytes) -> str:
    """`HTTP <status>`, plus the server's detail when the body states one (RFC 7807 JSON or short text)."""
    detail = ""
    if body:
        try:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                detail = str(parsed.get("detail") or parsed.get("message") or parsed.get("title") or "")
        except ValueError:
            detail = body.decode("utf-8", errors="replace")
    detail = " ".join(detail.split())[:300]
    return f"HTTP {status}: {detail}" if detail else f"HTTP {status}"


@dataclass
class DarwinClient:
    base_url: str
    token: str
    timeout: float = 60.0

    def _get(self, path: str) -> tuple[int, bytes]:
        req = urllib.request.Request(self.base_url + path, method="GET", headers={"User-Agent": "stella-quarantine-worker"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status, resp.read(1024 * 1024)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(64 * 1024)

    def pinned_keys(self) -> set[str] | None:
        """The public keys (hex) Darwin pins for verdicts, or None when it does not say (an older Darwin, no answer)."""
        try:
            status, body = self._get("/v1/quarantine/keys")
            listed = json.loads(body).get("keys") if status == 200 else None
        except (OSError, ValueError, AttributeError):
            return None
        if not isinstance(listed, list):
            return None
        return {str(item.get("publicKey", "")).lower() for item in listed if isinstance(item, dict)}

    def _post(self, path: str, body: dict[str, Any]) -> tuple[int, bytes]:
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base_url + path, data=data, method="POST", headers={
            "Authorization": f"Bearer {self.token}", "Content-Type": "application/json",
            "User-Agent": "stella-quarantine-worker"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status, resp.read(1024 * 1024)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(64 * 1024)

    # A Darwin that refused a stated budget once (an older one): claimed from without it after that.
    states_budget: bool = True

    def claim(self, worker: str, budget_seconds: int | None = None) -> dict[str, Any] | None:
        stated = budget_seconds is not None and self.states_budget
        status, body = self._post("/v1/quarantine/worker/claim", {"worker": worker, **({"budgetSeconds": budget_seconds} if stated else {})})
        if status == 422 and stated:
            self.states_budget = False
            status, body = self._post("/v1/quarantine/worker/claim", {"worker": worker})
        if status == 204:
            return None
        if status != 200:
            raise WorkerError(f"claim failed: {_http_why(status, body)}")
        try:
            job = json.loads(body).get("job")
        except (ValueError, AttributeError) as exc:
            raise WorkerError("claim answered with something other than a job") from exc
        if not isinstance(job, dict):
            raise WorkerError("claim answered without a job")
        return job

    def _deliver(self, path: str, body: dict[str, Any], sleep: Callable[[float], None]) -> tuple[int, str]:
        """POSTs, sent again while Darwin cannot take it (no answer, 429, 5xx): the last status (0: no answer) and why."""
        pause = DELIVERY_PAUSE
        for attempt in range(1, DELIVERY_TRIES + 1):
            try:
                status, resp = self._post(path, body)
                why = f"HTTP {status}" if 200 <= status < 300 else _http_why(status, resp)
            except OSError as exc:  # URLError, a refused connection, a timeout
                status, why = 0, f"Darwin could not be reached ({type(exc).__name__}: {str(exc)[:200]})"
            if status != 429 and status < 500 and status != 0:
                return status, why
            if attempt < DELIVERY_TRIES:
                sleep(pause)
                pause *= 2
        return status, why

    def post_verdict(self, job_id: str, document: dict, signature: dict, ledger_b64: str | None,
                     sleep: Callable[[float], None] = time.sleep) -> tuple[int, str]:
        body: dict[str, Any] = {"document": document, "signature": signature}
        if ledger_b64 is not None:
            body["ledger"] = ledger_b64
        return self._deliver(f"/v1/quarantine/worker/jobs/{urllib.parse.quote(job_id, safe='')}/verdict", body, sleep)

    def post_fail(self, job_id: str, reason: str, sleep: Callable[[float], None] = time.sleep) -> tuple[int, str]:
        return self._deliver(f"/v1/quarantine/worker/jobs/{urllib.parse.quote(job_id, safe='')}/fail",
                             {"reason": reason[:1000]}, sleep)


def test_subject_problem(test_packages: Path, job: dict[str, Any]) -> str | None:
    """Test mode: why a job is not a release the test registry in `test_packages` serves, or None.

    npm: `npm/<dir>/<version>/package.json` names it at that version; Open VSX: `openvsx/<publisher.name>/<version>/`;
    git: `git/<host>/<owner>/<repo>/<commit>/` (the subject's `#path` is a directory inside it)."""
    root = Path(test_packages)
    ecosystem, name, version = job.get("ecosystem"), str(job.get("name")), str(job.get("version"))
    served = False
    if ecosystem == "npm":
        for manifest in sorted((root / "npm").glob("*/*/package.json")):
            try:
                declared = json.loads(manifest.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(declared, dict) and declared.get("name") == name and declared.get("version") == version:
                served = True
                break
    elif ecosystem == "openvsx":
        served = (root / "openvsx" / name / version).is_dir()
    elif ecosystem == "git":
        parts = name.split("#", 1)[0].split("/")
        served = len(parts) == 3 and all(part not in ("", ".", "..") for part in parts) and (root / "git" / Path(*parts) / version).is_dir()
    if served:
        return None
    return (f"test mode: {str(ecosystem)[:20]} {name[:200]}@{version[:100]} is not a test subject this worker serves "
            "(only the releases in its --test-packages directory are run in test mode)")


def job_problem(job: dict[str, Any]) -> str | None:
    """Why a claimed job cannot be detonated as given, or None."""
    from blackbox.detonate import validate

    from blackbox.verdict import ECOSYSTEMS, KINDS

    if not isinstance(job.get("id"), str) or not _JOB_ID.fullmatch(job["id"]):
        return "the job id is missing or malformed"
    kind = job.get("kind", "package")
    if kind not in KINDS:
        return f"unsupported kind: {str(kind)[:40]}"
    ecosystem = job.get("ecosystem")
    if ecosystem not in ECOSYSTEMS:
        return f"unsupported ecosystem: {str(ecosystem)[:40]}"
    try:
        validate(ecosystem, job.get("name"), job.get("version"), job.get("previousVersion") or None, kind)
    except ValueError as exc:
        return str(exc)
    artifacts = job.get("artifacts", [])
    if not isinstance(artifacts, list) or not all(isinstance(a, dict) for a in artifacts):
        return "artifacts must be a list of objects"
    for art in artifacts:
        if art.get("sha256") is not None and (not isinstance(art["sha256"], str) or not _HEX64.fullmatch(art["sha256"])):
            return "an artifact's sha256 is not 64 hex characters"
    return None


def ledger_upload(ledger_path: Path) -> str | None:
    """base64 of the gzipped ledger, or None when it is over Darwin's 8 MB limit."""
    data = gzip.compress(Path(ledger_path).read_bytes(), mtime=0)
    if len(data) > MAX_LEDGER_UPLOAD:
        return None
    return base64.b64encode(data).decode("ascii")


def process_job(client: DarwinClient, job: dict[str, Any], key_path: Path, out_dir: Path, seconds: int,
                detonate_fn: Callable[..., Any], log: Callable[[str], None],
                sleep: Callable[[float], None] = time.sleep, test_packages: Path | None = None) -> str:
    """Detonate one claimed job and answer Darwin. Returns what happened, for the log. `test_packages`: test mode."""
    job_id = job.get("id")
    problem = job_problem(job)
    if problem is None and test_packages is not None:
        problem = test_subject_problem(test_packages, job)
    if problem is not None:
        if isinstance(job_id, str) and _JOB_ID.fullmatch(job_id):
            status, why = client.post_fail(job_id, f"rejected by the worker: {problem}", sleep)
            return f"job {job_id}: rejected ({problem})" + ("" if status == 204 else f"; Darwin was not told ({why})")
        return f"a job was rejected and could not be answered: {problem}"
    artifacts = [{k: a[k] for k in ("filename", "sha256", "integrity") if isinstance(a.get(k), str)}
                 for a in job.get("artifacts") or []]
    # The budget Darwin leased the job for, when it is less than this worker's: the detonation keeps within the lease.
    from blackbox.detonate import DEADLINE_GRACE_SECONDS

    leased = job.get("budgetSeconds")
    if isinstance(leased, int) and not isinstance(leased, bool) and leased - DEADLINE_GRACE_SECONDS < seconds:
        seconds = max(1, leased - DEADLINE_GRACE_SECONDS)
    try:
        result = detonate_fn(job["ecosystem"], job["name"], job["version"], key_path, out_dir,
                             previous=job.get("previousVersion") or None, job_id=job_id, job_artifacts=artifacts,
                             seconds=seconds, keep_home=False, kind=job.get("kind", "package"),
                             **({} if test_packages is None else {"test_packages": Path(test_packages)}))
    except Exception as exc:  # no verdict could be produced: tell Darwin, keep the lease honest
        reason = f"detonation failed before a verdict existed: {type(exc).__name__}: {str(exc)[:300]}"
        status, why = client.post_fail(job_id, reason, sleep)
        return f"job {job_id}: failed ({reason})" + ("" if status == 204 else f"; Darwin was not told ({why}), the lease will lapse")
    ledger_b64 = ledger_upload(result.run_dir / "ledger.jsonl")
    status, why = client.post_verdict(job_id, result.document, result.signature, ledger_b64, sleep)
    if status != 201:
        return (f"job {job_id}: verdict {result.document['verdict']} NOT accepted ({why}); the lease will lapse "
                f"(the signed verdict stays in {result.run_dir})")
    if ledger_b64 is None:
        log(f"job {job_id}: ledger over 8 MB gzipped, sent without it (kept in {result.run_dir})")
    return f"job {job_id}: {result.document['verdict']} posted ({result.run_dir.name})"


def run_worker(darwin_url: str, key_path: Path, out_dir: Path, once: bool, worker: str | None = None,
               poll_seconds: int = 30, seconds: int | None = None, detonate_fn: Callable[..., Any] | None = None,
               docker_check: Callable[[], bool] | None = None, max_jobs: int | None = None,
               arch_check: Callable[[], str | None] | None = None, ca_check: Callable[[], str | None] | None = None,
               log: Callable[[str], None] | None = None, sleep: Callable[[float], None] = time.sleep,
               test_packages: Path | None = None, sweep: Callable[[], list[str]] | None = None) -> int:
    """Claim and detonate until there is nothing to do (`once`: at most one job) or forever (loop). `test_packages`:
    test mode (the module docstring). `sweep`: what removes the sandboxes killed processes left (default: the docker
    runtime's sweep_orphans when detonating for real), before every claim."""
    from blackbox import detonate as det
    from blackbox import keys as keys_mod
    from blackbox.docker_runtime import docker_available, sweep_orphans

    log = log or (lambda msg: print(msg, flush=True))
    base_url = check_url(darwin_url)
    if test_packages is not None:
        if urllib.parse.urlsplit(base_url).hostname not in ("localhost", "127.0.0.1", "::1"):
            raise WorkerError("test mode needs a Darwin on this machine (a loopback URL): its releases are served by the "
                              "local test registry, which no other Darwin reads")
        if not Path(test_packages).is_dir():
            raise WorkerError(f"test mode: no test packages directory at {test_packages}")
    client = DarwinClient(base_url, read_token())
    docker_ok = docker_check or docker_available
    if not docker_ok():
        raise WorkerError("docker is not available; the worker only runs packages inside the docker runtime")
    try:
        det.check_architecture(arch_check)
    except det.DetonationError as exc:
        raise WorkerError(f"refusing to start: {exc}") from exc
    # A sandbox that does not trust this checkout's gateway fails every install: each job would come back not run.
    if detonate_fn is None or ca_check is not None:
        problem = (ca_check or det.sandbox_ca_problem)()
        if problem is not None:
            raise WorkerError(f"refusing to start: {problem}")
    if not Path(key_path).exists():
        raise WorkerError(f"no signing key at {key_path}")
    # Every verdict this worker signs is refused by a Darwin that does not pin its key: it would claim each job, run it
    # and see its verdict refused, until the attempts Darwin allows ran out and the queue was not run. Checked once here.
    public = keys_mod.load_private(Path(key_path)).public_key()
    pinned = client.pinned_keys()
    if pinned is not None and keys_mod.public_raw(public).hex() not in pinned:
        raise WorkerError(f"refusing to start: Darwin does not pin this worker's verdict key (key id {keys_mod.key_id(public)}), "
                          "so it would refuse every verdict; pin the key in Darwin's STELLA_VERDICT_KEYS first")
    worker = worker or f"stella-{socket.gethostname()[:40]}"
    # A detonation killed before its cleanup ran left its containers and networks; enough of them use up Docker's address
    # pools and every job after fails. Swept before each claim (this worker's own are cleaned up as each job ends).
    sweep = sweep or (sweep_orphans if detonate_fn is None else (lambda: []))
    detonate_fn = detonate_fn or det.detonate
    seconds = seconds or det.DEFAULT_SECONDS
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    done = 0
    backoff = poll_seconds
    while True:
        # Docker gone since the last job (the daemon stopped, the socket lost): claim nothing until it is back, or every
        # job claimed meanwhile would end as a run that failed for want of the sandbox.
        if not once and not docker_ok():
            log(f"docker is not available; claiming nothing, checking again in {backoff} s")
            sleep(backoff)
            backoff = min(backoff * 2, 600)
            continue
        try:
            removed = sweep()
        except Exception as exc:  # a sweep that fails leaves what it found; the claim goes on
            removed = []
            log(f"sweeping sandboxes killed processes left failed: {type(exc).__name__}: {str(exc)[:200]}")
        if removed:
            log(f"removed {len(removed)} sandbox resource(s) that killed detonations left: {', '.join(removed[:6])}"
                + (" ..." if len(removed) > 6 else ""))
        try:
            job = client.claim(worker, seconds + det.DEADLINE_GRACE_SECONDS)
        except (WorkerError, OSError) as exc:
            if once:
                raise WorkerError(str(exc)) from exc
            log(f"claim failed ({exc}); retrying in {backoff} s")
            sleep(backoff)
            backoff = min(backoff * 2, 600)
            continue
        backoff = poll_seconds
        if job is None:
            if once:
                log("nothing to do")
                return done
            sleep(poll_seconds)
            continue
        log(process_job(client, job, Path(key_path), Path(out_dir), seconds, detonate_fn, log, sleep, test_packages))
        done += 1
        if once or (max_jobs is not None and done >= max_jobs):
            return done
