"""The quarantine worker against a stand-in for Darwin Cloud's worker API (the shared contract)."""

from __future__ import annotations

import base64
import gzip
import json
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from blackbox import keys
from blackbox.quarantine_worker import (TOKEN_ENV, WorkerError, check_url, job_problem, process_job, run_worker,
                                        DarwinClient)

TOKEN = "dq_test_token_not_real"


class Darwin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    jobs: list[dict] = []
    posts: list[tuple[str, dict, str]] = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        Darwin.posts.append((self.path, body, self.headers.get("Authorization", "")))
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            return self._reply(401, b'{"error":"unauthorized"}')
        if self.path == "/v1/quarantine/worker/claim":
            if not Darwin.jobs:
                return self._reply(204, b"")
            return self._reply(200, json.dumps({"job": Darwin.jobs.pop(0)}).encode())
        if self.path.endswith("/verdict"):
            return self._reply(201, b'{"ok":true}')
        if self.path.endswith("/fail"):
            return self._reply(204, b"")
        return self._reply(404, b"{}")

    def _reply(self, status, payload):
        self.send_response(status)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        return


@pytest.fixture
def darwin():
    Darwin.jobs, Darwin.posts = [], []
    server = ThreadingHTTPServer(("127.0.0.1", 0), Darwin)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


@pytest.fixture
def key(tmp_path):
    priv, _ = keys.save_keypair(keys.generate(), tmp_path / "keys" / "q")
    return priv


@dataclass
class FakeResult:
    run_dir: Path
    document: dict
    signature: dict


def fake_detonate(calls):
    def detonate(ecosystem, name, version, key_path, out_dir, **kw):
        calls.append({"ecosystem": ecosystem, "name": name, "version": version, **kw})
        run_dir = Path(out_dir) / f"run-{len(calls)}"
        run_dir.mkdir(parents=True)
        (run_dir / "ledger.jsonl").write_bytes(b'{"index":0}\n' * 10)
        return FakeResult(run_dir, {"verdict": "no_harm_observed", "subject": {"name": name}}, {"schema": "stella-signature-v1"})
    return detonate


JOB = {"id": "job-123", "ecosystem": "npm", "name": "lodash", "version": "4.17.21", "previousVersion": "4.17.20",
       "artifacts": [{"filename": "lodash-4.17.21.tgz", "url": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                      "sha256": "a" * 64, "integrity": "sha512-x"}]}


def test_claims_detonates_and_posts_the_verdict(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [dict(JOB)]
    calls = []
    done = run_worker(darwin, key, tmp_path / "out", once=True, worker="w1", detonate_fn=fake_detonate(calls),
                      docker_check=lambda: True, log=lambda m: None)
    assert done == 1
    assert calls[0]["previous"] == "4.17.20" and calls[0]["job_id"] == "job-123" and calls[0]["keep_home"] is False
    assert calls[0]["job_artifacts"] == [{"filename": "lodash-4.17.21.tgz", "sha256": "a" * 64, "integrity": "sha512-x"}]
    claim, verdict_post = Darwin.posts
    assert claim[0] == "/v1/quarantine/worker/claim" and claim[1] == {"worker": "w1"} and claim[2] == f"Bearer {TOKEN}"
    assert verdict_post[0] == "/v1/quarantine/worker/jobs/job-123/verdict"
    body = verdict_post[1]
    assert body["document"]["verdict"] == "no_harm_observed" and body["signature"]["schema"] == "stella-signature-v1"
    assert gzip.decompress(base64.b64decode(body["ledger"])) == b'{"index":0}\n' * 10


def test_the_worker_refuses_to_start_on_another_architecture(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [dict(JOB)]
    Darwin.posts = []
    with pytest.raises(WorkerError, match="refusing to start: detonation runs on x86_64 only .* aarch64"):
        run_worker(darwin, key, tmp_path / "out", once=True, detonate_fn=fake_detonate([]),
                   docker_check=lambda: True, arch_check=lambda: "aarch64", log=lambda m: None)
    assert Darwin.posts == []  # nothing was claimed


def test_nothing_to_do(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    assert run_worker(darwin, key, tmp_path / "out", once=True, detonate_fn=fake_detonate([]),
                      docker_check=lambda: True, log=lambda m: None) == 0


def test_loop_waits_then_handles_jobs(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        Darwin.jobs.append(dict(JOB))

    done = run_worker(darwin, key, tmp_path / "out", once=False, poll_seconds=7, detonate_fn=fake_detonate([]),
                      docker_check=lambda: True, max_jobs=1, log=lambda m: None, sleep=sleep)
    assert done == 1 and sleeps == [7]


def test_bad_jobs_are_failed_not_run(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [{**JOB, "name": "../../etc/passwd"}]
    calls = []
    run_worker(darwin, key, tmp_path / "out", once=True, detonate_fn=fake_detonate(calls), docker_check=lambda: True,
               log=lambda m: None)
    assert calls == []
    path, body, _ = Darwin.posts[-1]
    assert path == "/v1/quarantine/worker/jobs/job-123/fail" and "rejected by the worker" in body["reason"]


def test_a_crash_before_a_verdict_is_reported_as_failure(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [dict(JOB)]

    def boom(*a, **k):
        raise RuntimeError("disk full")

    run_worker(darwin, key, tmp_path / "out", once=True, detonate_fn=boom, docker_check=lambda: True,
               log=lambda m: None)
    path, body, _ = Darwin.posts[-1]
    assert path.endswith("/job-123/fail") and "RuntimeError: disk full" in body["reason"]


def test_token_comes_from_the_environment_only(darwin, key, tmp_path, monkeypatch):
    monkeypatch.delenv(TOKEN_ENV, raising=False)
    with pytest.raises(WorkerError, match=TOKEN_ENV):
        run_worker(darwin, key, tmp_path / "out", once=True, docker_check=lambda: True)


def test_refuses_to_claim_without_docker(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [dict(JOB)]
    with pytest.raises(WorkerError, match="docker"):
        run_worker(darwin, key, tmp_path / "out", once=True, docker_check=lambda: False)
    assert Darwin.posts == [] and Darwin.jobs  # nothing claimed


def test_urls_must_be_https_except_loopback():
    assert check_url("https://darwin.example.com/") == "https://darwin.example.com"
    assert check_url("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    with pytest.raises(WorkerError):
        check_url("http://darwin.example.com")


@pytest.mark.parametrize("job,problem", [
    (JOB, None),
    ({**JOB, "previousVersion": None}, None),
    ({**JOB, "id": "a/b"}, "job id"),
    ({**JOB, "ecosystem": "cargo"}, "unsupported ecosystem"),
    ({**JOB, "version": "1.0; rm"}, "not a valid version"),
    ({**JOB, "artifacts": [{"filename": "x", "sha256": "zz"}]}, "sha256"),
])
def test_job_validation(job, problem):
    found = job_problem(job)
    assert (found is None) if problem is None else (problem in found)


def test_cli_wires_the_worker(monkeypatch, tmp_path):
    from blackbox import cli

    monkeypatch.delenv(TOKEN_ENV, raising=False)
    code = cli.main(["quarantine-worker", "--darwin-url", "https://darwin.example.com", "--key", str(tmp_path / "k"),
                     "--once"])
    assert code == 2


@pytest.mark.parametrize("job,problem", [
    ({**JOB, "kind": "mcp_server"}, None),
    ({**JOB, "kind": "ide_extension", "ecosystem": "openvsx", "name": "esbenp.prettier-vscode", "version": "12.4.0",
      "previousVersion": "12.3.0", "artifacts": []}, None),
    ({**JOB, "kind": "agent_skill", "ecosystem": "git", "name": "github.com/anthropics/skills#skills/pdf",
      "version": "a" * 40, "previousVersion": "b" * 40, "artifacts": []}, None),
    ({**JOB, "kind": "plugin"}, "unsupported kind"),
    ({**JOB, "kind": "ide_extension"}, "comes from vscode or openvsx"),
    ({**JOB, "kind": "agent_skill", "ecosystem": "git", "name": "github.com/a/b", "version": "main"}, "full commit SHA"),
    ({**JOB, "ecosystem": "vscode", "name": "a.b"}, "comes from npm or pypi"),
])
def test_job_kinds(job, problem):
    found = job_problem(job)
    assert (found is None) if problem is None else (problem in found), found


def test_the_kind_reaches_the_detonation(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [{"id": "job-9", "kind": "ide_extension", "ecosystem": "openvsx", "name": "esbenp.prettier-vscode",
                    "version": "12.4.0", "previousVersion": "12.3.0"}, dict(JOB)]
    calls = []
    run_worker(darwin, key, tmp_path / "out", once=False, detonate_fn=fake_detonate(calls), docker_check=lambda: True,
               max_jobs=2, log=lambda m: None, sleep=lambda s: None)
    assert [c["kind"] for c in calls] == ["ide_extension", "package"]  # absent kind means package
    assert calls[0]["ecosystem"] == "openvsx" and calls[0]["previous"] == "12.3.0"
