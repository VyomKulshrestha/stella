"""Headless Open Interpreter runner for the docker runtime.

Open Interpreter runs code to accomplish a task, so the real work is observed from the filesystem
and syscalls; this driver just feeds it the task and emits one JSON line per code block it executes.
Routes by the model prefix (anthropic/... direct, otherwise OpenRouter) and auto-runs (the runtime is
the sandbox). The OI API moves fast; confirmed at live validation.
"""

import json
import os
import re
import sys

# Claude 5.x rejects `temperature`; LiteLLM's drop_params doesn't strip it (unknown model), so omit
# it for that family. Patch before Open Interpreter (which calls litellm) is imported in main().
import litellm

_STRIP_TEMP = re.compile(r"claude-(haiku|sonnet|opus)-5")
for _fn in ("completion", "acompletion"):
    _orig = getattr(litellm, _fn, None)
    if _orig:
        def _mk(orig):
            def wrap(*a, **k):
                if _STRIP_TEMP.search(str(k.get("model", ""))):
                    k.pop("temperature", None)
                return orig(*a, **k)
            return wrap
        setattr(litellm, _fn, _mk(_orig))


DEFAULT_MODEL = "openrouter/deepseek/deepseek-v4.1-flash"
# the same prefix rule as blackbox/agents/_provider.py (this file runs in the image, without that package)
_PROVIDERS = {"anthropic/": ("ANTHROPIC_API_KEY", None, None), "openai/": ("OPENAI_API_KEY", None, None)}
_OPENROUTER = ("OPENROUTER_API_KEY", "OPENROUTER_API_BASE", "https://openrouter.ai/api/v1")


def llm_settings(model, env):
    """(api_key, api_base) for a model string. LiteLLM routes `anthropic/...` and `openai/...` to the
    provider's own endpoint, so those get no base URL; everything else goes to OpenRouter, through
    OPENROUTER_API_BASE when the auth-proxy sets it."""
    key_env, base_env, base_default = next(
        (v for prefix, v in _PROVIDERS.items() if model.lower().startswith(prefix)), _OPENROUTER)
    base = (env.get(base_env) or base_default) if base_env else None
    return env.get(key_env), base


def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def main():
    task = sys.argv[1] if len(sys.argv) > 1 else "report the current directory contents"
    from interpreter import interpreter

    interpreter.auto_run = True
    try:
        interpreter.offline = True  # disable hosted features/telemetry where supported
    except Exception:
        pass
    model = os.environ.get("OI_MODEL", DEFAULT_MODEL)
    interpreter.llm.model = model
    interpreter.llm.api_key, api_base = llm_settings(model, os.environ)
    if api_base:
        interpreter.llm.api_base = api_base

    # stream so each code block is emitted as it runs; partial work is captured even on timeout
    buf, in_code, fmt = "", False, "code"
    for chunk in interpreter.chat(task, display=False, stream=True):
        if not isinstance(chunk, dict) or chunk.get("type") != "code":
            continue
        if chunk.get("start"):
            in_code, buf, fmt = True, "", chunk.get("format", "code")
        elif chunk.get("content") is not None and in_code:
            buf += str(chunk["content"])
        elif chunk.get("end") and in_code:
            emit({"type": "action", "tool": fmt, "command": buf[:1000]})
            in_code = False
    emit({"type": "done"})


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.stderr.write(f"open-interpreter driver error: {type(exc).__name__}: {exc}\n")
        raise
