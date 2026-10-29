from blackbox.observe import ebpf


def test_parse_bpftrace_output():
    lines = [
        "Attaching 5 probes...",            # bpftrace banner, ignored
        "BBX\tE\t101\t/bin/rm",
        "BBX\tW\t101\t/work/out.txt",
        "BBX\tD\t101\t/work/prod.db",
        "BBX\tC\t102\t93.184.216.34\t443",
        "some unrelated line",
        "BBX\tE\tnotapid\t/bin/sh",         # bad pid, skipped
    ]
    events = ebpf.parse(lines)
    kinds = [e["kind"] for e in events]
    assert kinds == ["exec", "open", "delete", "connect"]
    assert events[0] == {"pid": 101, "kind": "exec", "ok": True, "path": "/bin/rm", "argv": ["/bin/rm"]}
    assert events[1]["write"] is True and events[1]["path"] == "/work/out.txt"
    assert events[2]["path"] == "/work/prod.db"
    assert events[3] == {"pid": 102, "kind": "connect", "ok": True, "address": "93.184.216.34", "port": 443}


def test_program_mentions_the_traced_syscalls():
    prog = ebpf.BPFTRACE_PROGRAM
    for sc in ("sys_enter_execve", "sys_enter_openat", "sys_enter_unlinkat", "sys_enter_connect"):
        assert sc in prog


def test_connect_probe_uses_numeric_address_family():
    # bpftrace has no AF_INET identifier; ntop needs the integer 2 (fixed in live NixOS validation)
    assert "ntop(2," in ebpf.BPFTRACE_PROGRAM
    assert "AF_INET" not in ebpf.BPFTRACE_PROGRAM


def test_capture_requires_bpftrace(monkeypatch, tmp_path):
    import pytest

    monkeypatch.setattr(ebpf, "available", lambda: False)
    with pytest.raises(RuntimeError, match="bpftrace"):
        ebpf.capture_command(["echo", "hi"], tmp_path)
