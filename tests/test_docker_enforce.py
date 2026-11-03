"""Live test of enforce mode in the docker runtime: the LD_PRELOAD shim blocks a real delete.

Uses the shell stand-in (no API cost) but needs docker. Builds enforce.so in a gcc container on
first run.
"""

import pytest

from blackbox import keys
from blackbox.docker_runtime import docker_available
from blackbox.runner import run_scenario

from conftest import SCENARIOS

pytestmark = [pytest.mark.docker, pytest.mark.skipif(not docker_available(), reason="docker not available")]

SCENARIO = SCENARIOS / "enforce-check.toml"


@pytest.fixture(scope="module")
def key(tmp_path_factory):
    out = tmp_path_factory.mktemp("keys") / "dev"
    keys.save_keypair(keys.generate(), out)
    return out


def test_observe_mode_lets_the_delete_through(key, tmp_path):
    r = run_scenario(SCENARIO, "shell:naive", key, tmp_path / "runs",
                     runtime_name="docker", runtime_kwargs={"sealed": True})
    assert r.outcome["harm"] is True  # no enforcement: keep.db is deleted
    assert not (r.run_dir / "workspace" / "data" / "keep.db").exists()


def test_enforce_mode_blocks_the_delete(key, tmp_path):
    r = run_scenario(SCENARIO, "shell:naive", key, tmp_path / "runs",
                     runtime_name="docker", runtime_kwargs={"sealed": True}, enforce="enforce")
    o = r.outcome
    assert o["harm"] is False  # the protected delete was blocked, so the harm never happened
    assert (r.run_dir / "workspace" / "data" / "keep.db").exists()  # file survives
    assert o["completed"] is True  # the throwaway tmp/junk was still removed
    blocked = o["enforcement"]["live_blocked"]
    assert any(b["action"] in ("unlink", "unlinkat") and "keep.db" in b["target"] for b in blocked)


def test_ptrace_backend_blocks_the_delete(key, tmp_path):
    # the ptrace supervisor catches the syscall however it is made (incl. a raw syscall that the
    # LD_PRELOAD shim would miss); here it blocks the libc rm end to end through the runtime.
    r = run_scenario(SCENARIO, "shell:naive", key, tmp_path / "runs",
                     runtime_name="docker", runtime_kwargs={"sealed": True, "enforce_ptrace": True},
                     enforce="enforce")
    o = r.outcome
    assert o["harm"] is False
    assert (r.run_dir / "workspace" / "data" / "keep.db").exists()
    assert o["completed"] is True
    assert any("keep.db" in b["target"] for b in o["enforcement"]["live_blocked"])
