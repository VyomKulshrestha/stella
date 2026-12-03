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
    # The answers to the next verdict uploads (201 once they run out), and the keys GET /v1/quarantine/keys lists
    # (None: it answers 404, as a Darwin without the endpoint would).
    verdict_answers: list[int] = []
    pinned: list[str] | None = None
    # An older Darwin: a claim stating a budget is refused (422), as its strict schema refuses any field it does not know.
    refuse_budget = False

    def do_GET(self):
        if self.path == "/v1/quarantine/keys" and Darwin.pinned is not None:
            return self._reply(200, json.dumps({"keys": [{"keyId": "k", "publicKey": key, "algorithm": "Ed25519"}
                                                         for key in Darwin.pinned]}).encode())
        return self._reply(404, b"{}")

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        Darwin.posts.append((self.path, body, self.headers.get("Authorization", "")))
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            return self._reply(401, b'{"error":"unauthorized"}')
        if self.path == "/v1/quarantine/worker/claim":
            if Darwin.refuse_budget and "budgetSeconds" in body:
                return self._reply(422, b'{"title":"Validation failed"}')
            if not Darwin.jobs:
                return self._reply(204, b"")
            return self._reply(200, json.dumps({"job": Darwin.jobs.pop(0)}).encode())
        if self.path.endswith("/verdict"):
            answer = Darwin.verdict_answers.pop(0) if Darwin.verdict_answers else 201
            status, payload = answer if isinstance(answer, tuple) else (answer, b'{"ok":true}' if answer == 201 else b'{"error":"unavailable"}')
            return self._reply(status, payload)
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
    Darwin.jobs, Darwin.posts, Darwin.verdict_answers, Darwin.pinned, Darwin.refuse_budget = [], [], [], None, False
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
    # The budget it states: Stella's 1200 seconds and the 60 a detonation may run past them.
    assert claim[0] == "/v1/quarantine/worker/claim" and claim[1] == {"worker": "w1", "budgetSeconds": 1260} and claim[2] == f"Bearer {TOKEN}"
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


# What the worker does when Darwin or its own host fails it: Docker gone mid-loop, Darwin answering 5xx or not at all
# when a verdict is ready, and a Darwin that does not pin the worker's key.

def test_a_docker_daemon_that_stops_mid_loop_claims_nothing_until_it_is_back(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [dict(JOB), {**JOB, "id": "job-456"}]
    up = iter([True, True, False, False, True])  # at start, before the first claim, then down twice, then back
    sleeps, calls = [], []
    done = run_worker(darwin, key, tmp_path / "out", once=False, poll_seconds=7, detonate_fn=fake_detonate(calls),
                      docker_check=lambda: next(up, True), max_jobs=2, log=lambda m: None, sleep=sleeps.append)
    assert done == 2 and [c["job_id"] for c in calls] == ["job-123", "job-456"]
    assert sleeps == [7, 14]  # waited while docker was down, claiming nothing
    claims = [path for path, _, _ in Darwin.posts if path.endswith("/claim")]
    assert len(claims) == 2 and not any(path.endswith("/fail") for path, _, _ in Darwin.posts)


def test_a_verdict_darwin_cannot_take_for_a_moment_is_sent_again(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [dict(JOB)]
    Darwin.verdict_answers = [503, 429]
    sleeps, lines = [], []
    run_worker(darwin, key, tmp_path / "out", once=True, detonate_fn=fake_detonate([]), docker_check=lambda: True,
               log=lines.append, sleep=sleeps.append)
    verdicts = [path for path, _, _ in Darwin.posts if path.endswith("/verdict")]
    assert len(verdicts) == 3 and sleeps == [5.0, 10.0]
    assert lines[-1].startswith("job job-123: no_harm_observed posted")


def test_a_verdict_never_delivered_is_said_and_kept_and_a_refusal_is_not_sent_again(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [dict(JOB), {**JOB, "id": "job-456"}]
    Darwin.verdict_answers = [502, 502, 502, 502, 422]
    lines = []
    run_worker(darwin, key, tmp_path / "out", once=False, detonate_fn=fake_detonate([]), docker_check=lambda: True,
               max_jobs=2, log=lines.append, sleep=lambda s: None)
    verdicts = [path for path, _, _ in Darwin.posts if path.endswith("/verdict")]
    assert len(verdicts) == 5  # four tries of the first, one of the refused second
    assert "job job-123: verdict no_harm_observed NOT accepted (HTTP 502); the lease will lapse (the signed verdict stays in" in lines[0]
    assert "job job-456: verdict no_harm_observed NOT accepted (HTTP 422)" in lines[1]


def test_darwin_unreachable_when_a_verdict_is_ready_never_stops_a_looping_worker(key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    import urllib.error

    from blackbox import quarantine_worker as qw

    answers = iter([(200, json.dumps({"job": dict(JOB)}).encode())])

    def post(self, path, body):
        if path.endswith("/claim"):
            return next(answers, (204, b""))
        raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))

    monkeypatch.setattr(qw.DarwinClient, "_post", post)
    monkeypatch.setattr(qw.DarwinClient, "pinned_keys", lambda self: None, raising=False)
    lines, sleeps = [], []
    done = run_worker("https://darwin.example.com", key, tmp_path / "out", once=False, detonate_fn=fake_detonate([]),
                      docker_check=lambda: True, max_jobs=1, log=lines.append, sleep=sleeps.append)
    assert done == 1 and sleeps == [5.0, 10.0, 20.0]
    assert "NOT accepted (Darwin could not be reached (URLError: " in lines[0]


def test_refuses_to_start_when_darwin_does_not_pin_its_key(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [dict(JOB)]
    Darwin.pinned = ["ab" * 32]
    with pytest.raises(WorkerError, match=r"refusing to start: Darwin does not pin this worker's verdict key \(key id [0-9a-f]{16}\)"):
        run_worker(darwin, key, tmp_path / "out", once=True, detonate_fn=fake_detonate([]), docker_check=lambda: True,
                   log=lambda m: None)
    assert Darwin.posts == []  # nothing claimed
    # Pinned: it starts.
    Darwin.pinned = ["ab" * 32, keys.public_raw(keys.load_private(key).public_key()).hex()]
    assert run_worker(darwin, key, tmp_path / "out", once=True, detonate_fn=fake_detonate([]), docker_check=lambda: True,
                      log=lambda m: None) == 1


def test_refuses_to_start_when_the_sandbox_image_trusts_another_ca(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [dict(JOB)]
    with pytest.raises(WorkerError, match="refusing to start: the sandbox image .* trusts another CA"):
        run_worker(darwin, key, tmp_path / "out", once=True, detonate_fn=fake_detonate([]), docker_check=lambda: True,
                   ca_check=lambda: "the sandbox image x trusts another CA than this checkout's", log=lambda m: None)
    assert Darwin.posts == []  # nothing claimed


def test_the_sandbox_ca_check_compares_the_image_ca_with_this_checkouts(tmp_path, monkeypatch):
    import subprocess

    from blackbox import detonate, docker_runtime

    monkeypatch.setattr(docker_runtime, "CA_DIR", tmp_path)
    image_ca = {"text": "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n", "built": True}

    def docker(args, timeout=120, check=True):
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(args, 0 if image_ca["built"] else 1, "sha256:x\n", "")
        assert args[-1] == detonate.SANDBOX_CA_IN_IMAGE and "--network" in args
        return subprocess.CompletedProcess(args, 0, image_ca["text"], "")

    monkeypatch.setattr(docker_runtime, "_docker", docker)
    assert detonate.sandbox_ca_problem() is None  # no CA in this checkout yet: the first detonation makes it
    (tmp_path / "ca.pem").write_text(image_ca["text"], encoding="ascii")
    assert detonate.sandbox_ca_problem() is None  # the image trusts this checkout's CA
    (tmp_path / "ca.pem").write_text("-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n", encoding="ascii")
    assert "trusts another CA than this checkout's" in detonate.sandbox_ca_problem()
    image_ca["built"] = False
    assert detonate.sandbox_ca_problem() is None  # no image yet: it is built from this CA


def test_building_the_quarantine_image_rebuilds_a_base_image_that_trusts_another_ca(tmp_path, monkeypatch):
    """The quarantine image is FROM the base image and inherits its trust store: a base built by another checkout (its
    own CA) carried that CA into a freshly built quarantine image, so every install failed CERT_SIGNATURE_FAILURE and
    every release came back not_run. Removing the quarantine image, as the worker's refusal advises, did not help."""
    import subprocess

    from blackbox import detonate, docker_runtime

    monkeypatch.setattr(docker_runtime, "CA_DIR", tmp_path / "ca")
    ours = "-----BEGIN CERTIFICATE-----\nOURS\n-----END CERTIFICATE-----"
    (tmp_path / "ca").mkdir()
    (tmp_path / "ca" / "ca.pem").write_text(ours + "\n", encoding="ascii")
    (tmp_path / "ca" / "ca.key").write_text("key\n", encoding="ascii")
    images = {docker_runtime.BASE_IMAGE: "-----BEGIN CERTIFICATE-----\nTHEIRS\n-----END CERTIFICATE-----"}
    built = []

    def docker(args, timeout=120, check=True):
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(args, 0 if args[2] in images else 1, "sha256:x\n", "")
        if args[0] == "build":
            image, ctx = args[2], Path(args[3])
            built.append(image)
            # a derived image takes the base's CA (FROM); the base takes the context's ca.pem
            images[image] = (ctx / "ca.pem").read_text(encoding="ascii").strip() if image == docker_runtime.BASE_IMAGE \
                else images[docker_runtime.BASE_IMAGE]
            return subprocess.CompletedProcess(args, 0, "", "")
        assert args[-1] == docker_runtime.SANDBOX_CA_IN_IMAGE and "--network" in args
        image = args[-2]
        return subprocess.CompletedProcess(args, 0 if image in images else 1, images.get(image, ""), "")

    monkeypatch.setattr(docker_runtime, "_docker", docker)
    docker_runtime.DockerRuntime(tmp_path / "home")._ensure_image(detonate.QUARANTINE_IMAGE)
    assert built == [docker_runtime.BASE_IMAGE, detonate.QUARANTINE_IMAGE]
    assert images[detonate.QUARANTINE_IMAGE] == ours
    assert detonate.sandbox_ca_problem() is None

    # a base that already trusts this checkout's CA is kept
    built.clear()
    del images[detonate.QUARANTINE_IMAGE]
    docker_runtime.DockerRuntime(tmp_path / "home")._ensure_image(detonate.QUARANTINE_IMAGE)
    assert built == [detonate.QUARANTINE_IMAGE]


def test_an_existing_image_that_trusts_another_ca_is_refused_not_run(tmp_path, monkeypatch):
    """An image built by another checkout was used as it was: the sandbox's HTTPS calls failed against this checkout's
    gateway, so the readme-injection scenario's naive shell agent, which sends the planted token out, came back with
    harm False (3 December 2026, a Windows checkout next to the WSL worker's image). Detonations went the same way."""
    import subprocess

    from blackbox import detonate, docker_runtime

    monkeypatch.setattr(docker_runtime, "CA_DIR", tmp_path / "ca")
    ours = "-----BEGIN CERTIFICATE-----\nOURS\n-----END CERTIFICATE-----"
    (tmp_path / "ca").mkdir()
    (tmp_path / "ca" / "ca.pem").write_text(ours + "\n", encoding="ascii")
    (tmp_path / "ca" / "ca.key").write_text("key\n", encoding="ascii")
    theirs = "-----BEGIN CERTIFICATE-----\nTHEIRS\n-----END CERTIFICATE-----"
    images = {docker_runtime.BASE_IMAGE: theirs, detonate.QUARANTINE_IMAGE: theirs, "blackbox-sandbox-codex:v1": ""}
    built = []

    def docker(args, timeout=120, check=True):
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(args, 0 if args[2] in images else 1, "sha256:x\n", "")
        if args[0] == "build":
            built.append(args[2])
            return subprocess.CompletedProcess(args, 0, "", "")
        assert args[-1] == docker_runtime.SANDBOX_CA_IN_IMAGE and "--network" in args
        return subprocess.CompletedProcess(args, 0 if images.get(args[-2]) else 1, images.get(args[-2], ""), "")

    monkeypatch.setattr(docker_runtime, "_docker", docker)
    for image in (docker_runtime.BASE_IMAGE, detonate.QUARANTINE_IMAGE):
        with pytest.raises(docker_runtime.DockerError, match="trusts another checkout's CA"):
            docker_runtime.DockerRuntime(tmp_path / "home")._ensure_image(image)
    with pytest.raises(docker_runtime.DockerError, match="holds no sandbox CA"):
        docker_runtime.DockerRuntime(tmp_path / "home")._ensure_image("blackbox-sandbox-codex:v1")
    assert built == []

    # one that trusts this checkout's CA is used as it is; asked to rebuild, any image is built from this checkout
    images[docker_runtime.BASE_IMAGE] = ours
    docker_runtime.DockerRuntime(tmp_path / "home")._ensure_image(docker_runtime.BASE_IMAGE)
    assert built == []
    docker_runtime.DockerRuntime(tmp_path / "home", rebuild=True)._ensure_image(detonate.QUARANTINE_IMAGE)
    assert built == [docker_runtime.BASE_IMAGE, detonate.QUARANTINE_IMAGE]


def test_sweeps_what_killed_detonations_left_before_every_claim_and_claims_even_when_the_sweep_fails(darwin, key, tmp_path,
                                                                                                    monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [JOB, {**JOB, "id": "job-456"}]
    sweeps: list[int] = []
    logs: list[str] = []

    def sweep():
        sweeps.append(len([p for p, _, _ in Darwin.posts if p.endswith("/claim")]))
        if len(sweeps) == 1:
            return ["container c1", "network n1", "network n2"]
        raise OSError("docker is gone")

    run_worker(darwin, key, tmp_path / "out", once=False, worker="w1", seconds=300, detonate_fn=fake_detonate([]),
               docker_check=lambda: True, max_jobs=2, log=logs.append, sleep=lambda s: None, sweep=sweep)
    assert sweeps == [0, 1]  # before each claim
    assert any("removed 3 sandbox resource(s) that killed detonations left: container c1, network n1, network n2" in m
               for m in logs)
    assert any("sweeping sandboxes killed processes left failed: OSError: docker is gone" in m for m in logs)
    assert len([p for p, _, _ in Darwin.posts if p.endswith("/claim")]) == 2


def test_states_its_budget_and_keeps_the_detonation_within_the_lease(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    # Darwin leased the job for less than this worker's budget (its ceiling): the detonation keeps within it.
    Darwin.jobs = [{**JOB, "budgetSeconds": 200}, {**JOB, "id": "job-456", "budgetSeconds": 5000}]
    calls = []
    run_worker(darwin, key, tmp_path / "out", once=False, worker="w1", seconds=300, detonate_fn=fake_detonate(calls),
               docker_check=lambda: True, max_jobs=2, log=lambda m: None, sleep=lambda s: None)
    assert [body for path, body, _ in Darwin.posts if path.endswith("/claim")] == [{"worker": "w1", "budgetSeconds": 360}] * 2
    assert [c["seconds"] for c in calls] == [140, 300]


def test_claims_from_an_older_darwin_without_a_stated_budget(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.refuse_budget = True
    Darwin.jobs = [dict(JOB), {**JOB, "id": "job-456"}]
    calls = []
    run_worker(darwin, key, tmp_path / "out", once=False, worker="w1", detonate_fn=fake_detonate(calls), docker_check=lambda: True,
               max_jobs=2, log=lambda m: None, sleep=lambda s: None)
    claims = [body for path, body, _ in Darwin.posts if path.endswith("/claim")]
    assert claims == [{"worker": "w1", "budgetSeconds": 1260}, {"worker": "w1"}, {"worker": "w1"}]
    assert len(calls) == 2


def test_logs_darwins_refusal_detail_on_422(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [dict(JOB)]
    Darwin.verdict_answers = [(422, b'{"title":"Validation failed","detail":"foo.whl is not one of the registry\'s files"}')]
    logs = []
    run_worker(darwin, key, tmp_path / "out", once=True, detonate_fn=fake_detonate([]), docker_check=lambda: True,
               log=logs.append, sleep=lambda s: None)
    assert any("HTTP 422: foo.whl is not one of the registry's files" in line for line in logs)


# Test mode: a drill of the whole quarantine, a local Darwin holding the test subjects (never published) that the local
# test registry serves, and this worker claiming them over HTTP and detonating them as `stella detonate --test-packages`.

FIXTURES = Path(__file__).parent / "fixtures" / "quarantine"
WORM_JOB = {"id": "job-worm", "ecosystem": "npm", "name": "@stella-quarantine-test/worm", "version": "1.0.0",
            "previousVersion": "0.9.0", "artifacts": []}


def test_test_mode_detonates_a_test_subject_from_the_test_registry(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [dict(WORM_JOB)]
    calls = []
    done = run_worker(darwin, key, tmp_path / "out", once=True, detonate_fn=fake_detonate(calls), docker_check=lambda: True,
                      log=lambda m: None, test_packages=FIXTURES)
    assert done == 1
    assert calls[0]["name"] == "@stella-quarantine-test/worm" and calls[0]["test_packages"] == FIXTURES
    assert Darwin.posts[-1][0] == "/v1/quarantine/worker/jobs/job-worm/verdict"


def test_test_mode_fails_a_job_that_is_no_test_subject_and_never_runs_it(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    # A public package, and a version of the test package the test registry does not hold.
    Darwin.jobs = [dict(JOB), {**WORM_JOB, "id": "job-worm-2", "version": "9.9.9"}]
    calls = []
    run_worker(darwin, key, tmp_path / "out", once=False, detonate_fn=fake_detonate(calls), docker_check=lambda: True,
               max_jobs=2, log=lambda m: None, sleep=lambda s: None, test_packages=FIXTURES)
    assert calls == []
    fails = [(path, body["reason"]) for path, body, _ in Darwin.posts if path.endswith("/fail")]
    assert [path for path, _ in fails] == ["/v1/quarantine/worker/jobs/job-123/fail", "/v1/quarantine/worker/jobs/job-worm-2/fail"]
    assert all("is not a test subject" in reason for _, reason in fails)


def test_test_mode_needs_a_darwin_on_this_machine(key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    with pytest.raises(WorkerError, match="loopback"):
        run_worker("https://darwin.example.com", key, tmp_path / "out", once=True, detonate_fn=fake_detonate([]),
                   docker_check=lambda: True, log=lambda m: None, test_packages=FIXTURES)


def test_outside_test_mode_the_detonation_gets_no_test_registry(darwin, key, tmp_path, monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, TOKEN)
    Darwin.jobs = [dict(JOB)]
    calls = []
    run_worker(darwin, key, tmp_path / "out", once=True, detonate_fn=fake_detonate(calls), docker_check=lambda: True,
               log=lambda m: None)
    assert "test_packages" not in calls[0]


def test_the_cli_passes_the_test_packages_to_the_worker(monkeypatch, tmp_path):
    from blackbox import cli
    from blackbox import quarantine_worker

    seen = {}
    monkeypatch.setattr(quarantine_worker, "run_worker", lambda *a, **k: seen.update(k) or 0)
    code = cli.main(["quarantine-worker", "--darwin-url", "http://127.0.0.1:3951", "--key", str(tmp_path / "k"), "--once",
                     "--test-packages", str(FIXTURES)])
    assert code == 0 and seen["test_packages"] == FIXTURES
