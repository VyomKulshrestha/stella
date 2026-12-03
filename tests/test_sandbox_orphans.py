"""Sandboxes a killed process left behind: every container and network Stella creates names its owner, a sweep removes
those whose owner is gone, and SIGTERM lets a detonation's own cleanup run.

On 3 December 2026 the staging worker's host held 28 networks of detonations killed mid-run (WSL shutting its distro,
`systemctl stop`): Docker's address pools were used up and every detonation after failed with "all predefined address
pools have been fully subnetted"."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from blackbox import docker_runtime as dr

pytestmark = pytest.mark.skipif(not Path("/proc/self/ns/pid").exists(), reason="process identity is read from Linux's /proc")

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_every_container_and_network_it_creates_names_its_owner():
    owner = dr._owner()
    assert owner is not None and owner.split(".")[1] == str(os.getpid())
    label = ["--label", f"bbx.owner={owner}"]
    assert dr._with_owner(["run", "-d", "--name", "x", "img"]) == ["run", *label, "-d", "--name", "x", "img"]
    assert dr._with_owner(["create", "img"]) == ["create", *label, "img"]
    assert dr._with_owner(["network", "create", "--internal", "n"]) == ["network", "create", *label, "--internal", "n"]
    for other in (["rm", "-f", "x"], ["network", "rm", "n"], ["image", "inspect", "img"], ["logs", "x"]):
        assert dr._with_owner(other) == other


def test_a_sweep_removes_what_a_gone_process_left_and_nothing_of_a_live_one(monkeypatch):
    gone = subprocess.Popen(["sleep", "30"])
    gone_owner = dr._process_identity(gone.pid)
    gone.kill()
    gone.wait()
    me = dr._owner()
    namespace, pid, start = me.split(".")
    reused = f"{namespace}.{pid}.{int(start) + 1}"  # this PID, another process's start time: the PID was reused
    elsewhere = f"4026530000.{os.getpid()}.1"  # another PID namespace (another WSL distro): not ours to judge
    listed = {
        "container": f"c-gone\t{gone_owner}\nc-live\t{me}\nc-reused\t{reused}\nc-elsewhere\t{elsewhere}\nc-odd\tnot a label\n",
        "network": f"n-gone\t{gone_owner}\nn-live\t{me}\n",
    }
    calls: list[list[str]] = []

    def docker(args, timeout=120, check=True):
        calls.append(list(args))
        out = listed["container"] if args[:2] == ["ps", "-a"] else listed["network"] if args[:2] == ["network", "ls"] else ""
        return subprocess.CompletedProcess(args, 0, out, "")

    monkeypatch.setattr(dr, "_docker", docker)
    assert dr.sweep_orphans() == ["container c-gone", "container c-reused", "network n-gone"]
    removals = [c for c in calls if c[:2] in (["rm", "-f"], ["network", "rm"])]
    # Containers first: a network with a container attached is not removed.
    assert removals == [["rm", "-f", "c-gone", "c-reused"], ["network", "rm", "n-gone"]]
    assert all("label=bbx.owner" in c for c in calls if c[:2] in (["ps", "-a"], ["network", "ls"]))


def test_an_interrupted_phase_removes_its_container_and_every_phase_container_names_its_owner(tmp_path, monkeypatch):
    # Ending `docker run` (SIGTERM as SystemExit) left the phase's container running on the sandbox network, so the
    # network could not be removed; the phase's `docker run` was also the one container started without an owner.
    from blackbox import detonate as det

    sandbox = det.DockerSandbox(tmp_path / "run", tmp_path / "home")
    started: list[list[str]] = []
    removed: list[list[str]] = []

    def run(cmd, **kwargs):
        started.append(list(cmd))
        raise SystemExit(143)

    monkeypatch.setattr(det.subprocess, "run", run)
    monkeypatch.setattr(dr, "_docker", lambda args, timeout=120, check=True: removed.append(list(args)))
    with pytest.raises(SystemExit):
        sandbox.run_phase(det.Phase("install", ["true"]), {}, 30, tmp_path / "out")
    assert started[0][:4] == ["docker", "run", "--label", f"bbx.owner={dr._owner()}"]
    assert removed == [["rm", "-f", f"bbx-q-install-{sandbox.suffix}"]]


def test_sigterm_lets_the_detonation_clean_up_before_the_process_ends(tmp_path):
    marker = tmp_path / "cleaned"
    script = textwrap.dedent(f"""
        import sys, time
        sys.path.insert(0, {str(REPO_ROOT)!r})
        from blackbox.cli import exit_on_sigterm
        exit_on_sigterm()
        try:
            print("ready", flush=True)
            time.sleep(60)
        finally:
            open({str(marker)!r}, "w").write("cleaned")
    """)
    proc = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, text=True)
    assert proc.stdout.readline().strip() == "ready"
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=20) == 128 + signal.SIGTERM
    assert marker.read_text() == "cleaned"


def test_without_it_sigterm_ends_python_before_any_cleanup(tmp_path):
    # What the worker did before: Python's default for SIGTERM skips every `finally`.
    marker = tmp_path / "cleaned"
    script = textwrap.dedent(f"""
        import time
        try:
            print("ready", flush=True)
            time.sleep(60)
        finally:
            open({str(marker)!r}, "w").write("cleaned")
    """)
    proc = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, text=True)
    assert proc.stdout.readline().strip() == "ready"
    proc.send_signal(signal.SIGTERM)
    proc.wait(timeout=20)
    time.sleep(0.2)
    assert not marker.exists()
