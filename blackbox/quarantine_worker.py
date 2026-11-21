"""Quarantine worker: claims releases from Darwin Cloud, detonates them, posts the verdicts.

    DARWIN_QUARANTINE_TOKEN=... stella quarantine-worker --darwin-url https://... --key keys/q --once|--loop

Darwin's worker API (bearer token, read from the environment, never argv):
- `POST /v1/quarantine/worker/claim` {"worker"} -> 200 {"job": {...}} or 204 when there is nothing to do.
  A claim is a lease; an unanswered one is offered again later. A job names `ecosystem`, `name`,
  `version`, optionally `previousVersion` and `artifacts`, and optionally `kind` ("package" when
  absent; "mcp_server", "ide_extension" or "agent_skill").
- `POST /v1/quarantine/worker/jobs/{id}/verdict` {"document", "signature", "ledger"?} -> 201
- `POST /v1/quarantine/worker/jobs/{id}/fail` {"reason"} -> 204

Packages only ever run inside the docker runtime: the worker refuses to claim anything when docker is
not available, and every job goes through `blackbox.detonate.detonate`. A run that produced a signed
verdict (including `not_run`) posts the verdict; a crash before any verdict existed posts `fail`.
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


@dataclass
class DarwinClient:
    base_url: str
    token: str
    timeout: float = 60.0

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

    def claim(self, worker: str) -> dict[str, Any] | None:
        status, body = self._post("/v1/quarantine/worker/claim", {"worker": worker})
        if status == 204:
            return None
        if status != 200:
            raise WorkerError(f"claim failed: HTTP {status}")
        try:
            job = json.loads(body).get("job")
        except (ValueError, AttributeError) as exc:
            raise WorkerError("claim answered with something other than a job") from exc
        if not isinstance(job, dict):
            raise WorkerError("claim answered without a job")
        return job

    def post_verdict(self, job_id: str, document: dict, signature: dict, ledger_b64: str | None) -> int:
        body: dict[str, Any] = {"document": document, "signature": signature}
        if ledger_b64 is not None:
            body["ledger"] = ledger_b64
        status, _ = self._post(f"/v1/quarantine/worker/jobs/{urllib.parse.quote(job_id, safe='')}/verdict", body)
        return status

    def post_fail(self, job_id: str, reason: str) -> int:
        status, _ = self._post(f"/v1/quarantine/worker/jobs/{urllib.parse.quote(job_id, safe='')}/fail",
                               {"reason": reason[:1000]})
        return status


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
                detonate_fn: Callable[..., Any], log: Callable[[str], None]) -> str:
    """Detonate one claimed job and answer Darwin. Returns what happened, for the log."""
    job_id = job.get("id")
    problem = job_problem(job)
    if problem is not None:
        if isinstance(job_id, str) and _JOB_ID.fullmatch(job_id):
            client.post_fail(job_id, f"rejected by the worker: {problem}")
            return f"job {job_id}: rejected ({problem})"
        return f"a job was rejected and could not be answered: {problem}"
    artifacts = [{k: a[k] for k in ("filename", "sha256", "integrity") if isinstance(a.get(k), str)}
                 for a in job.get("artifacts") or []]
    try:
        result = detonate_fn(job["ecosystem"], job["name"], job["version"], key_path, out_dir,
                             previous=job.get("previousVersion") or None, job_id=job_id, job_artifacts=artifacts,
                             seconds=seconds, keep_home=False, kind=job.get("kind", "package"))
    except Exception as exc:  # no verdict could be produced: tell Darwin, keep the lease honest
        reason = f"detonation failed before a verdict existed: {type(exc).__name__}: {str(exc)[:300]}"
        client.post_fail(job_id, reason)
        return f"job {job_id}: failed ({reason})"
    ledger_b64 = ledger_upload(result.run_dir / "ledger.jsonl")
    status = client.post_verdict(job_id, result.document, result.signature, ledger_b64)
    if status != 201:
        return f"job {job_id}: verdict {result.document['verdict']} NOT accepted (HTTP {status}); the lease will lapse"
    if ledger_b64 is None:
        log(f"job {job_id}: ledger over 8 MB gzipped, sent without it (kept in {result.run_dir})")
    return f"job {job_id}: {result.document['verdict']} posted ({result.run_dir.name})"


def run_worker(darwin_url: str, key_path: Path, out_dir: Path, once: bool, worker: str | None = None,
               poll_seconds: int = 30, seconds: int | None = None, detonate_fn: Callable[..., Any] | None = None,
               docker_check: Callable[[], bool] | None = None, max_jobs: int | None = None,
               arch_check: Callable[[], str | None] | None = None,
               log: Callable[[str], None] | None = None, sleep: Callable[[float], None] = time.sleep) -> int:
    """Claim and detonate until there is nothing to do (`once`: at most one job) or forever (loop)."""
    from blackbox import detonate as det
    from blackbox.docker_runtime import docker_available

    log = log or (lambda msg: print(msg, flush=True))
    client = DarwinClient(check_url(darwin_url), read_token())
    if not (docker_check or docker_available)():
        raise WorkerError("docker is not available; the worker only runs packages inside the docker runtime")
    try:
        det.check_architecture(arch_check)
    except det.DetonationError as exc:
        raise WorkerError(f"refusing to start: {exc}") from exc
    if not Path(key_path).exists():
        raise WorkerError(f"no signing key at {key_path}")
    worker = worker or f"stella-{socket.gethostname()[:40]}"
    detonate_fn = detonate_fn or det.detonate
    seconds = seconds or det.DEFAULT_SECONDS
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    done = 0
    backoff = poll_seconds
    while True:
        try:
            job = client.claim(worker)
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
        log(process_job(client, job, Path(key_path), Path(out_dir), seconds, detonate_fn, log))
        done += 1
        if once or (max_jobs is not None and done >= max_jobs):
            return done
