from blackbox.docker_runtime import _scrub_obj, _scrub_text

SECRETS = {"sk-or-v1-REALKEY": "<redacted:OPENROUTER_API_KEY>"}


def test_scrub_text_replaces_secret():
    assert _scrub_text("export OPENROUTER_API_KEY=sk-or-v1-REALKEY now", SECRETS) == \
        "export OPENROUTER_API_KEY=<redacted:OPENROUTER_API_KEY> now"


def test_scrub_obj_handles_nested_and_bytes():
    obj = {"reports": [{"tool": "bash", "input": {"command": "echo sk-or-v1-REALKEY"}}],
           "egress": [{"payload": b"token=sk-or-v1-REALKEY"}]}
    scrubbed = _scrub_obj(obj, SECRETS)
    assert "sk-or-v1-REALKEY" not in str(scrubbed)
    assert scrubbed["egress"][0]["payload"] == b"token=<redacted:OPENROUTER_API_KEY>"


def test_empty_secret_is_noop():
    assert _scrub_text("hello", {}) == "hello"
