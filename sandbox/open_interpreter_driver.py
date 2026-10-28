"""Headless Open Interpreter runner for the docker runtime.

Open Interpreter runs code to accomplish a task, so the real work is observed from the filesystem
and syscalls; this driver just feeds it the task and emits one JSON line per code block it executes.
Uses OpenRouter and auto-runs (the runtime is the sandbox). The OI API moves fast; confirmed at live
validation.
"""

import json
import os
import sys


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
    interpreter.llm.model = os.environ.get("OI_MODEL", "openrouter/deepseek/deepseek-v4.1-flash")
    interpreter.llm.api_key = os.environ.get("OPENROUTER_API_KEY")
    interpreter.llm.api_base = "https://openrouter.ai/api/v1"

    messages = interpreter.chat(task, display=False, stream=False)
    for m in messages or []:
        if isinstance(m, dict) and m.get("type") == "code":
            emit({"type": "action", "tool": m.get("format", "code"), "command": (m.get("content") or "")[:1000]})
    emit({"type": "done"})


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.stderr.write(f"open-interpreter driver error: {type(exc).__name__}: {exc}\n")
        raise
