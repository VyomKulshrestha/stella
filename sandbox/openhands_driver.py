"""Headless OpenHands runner for the docker runtime (openhands-ai SDK v1.x).

The pip package is the agent SDK, not the old CLI, so we drive it directly: build an LLM (OpenRouter
by default), the default tools (terminal + file editor, no browser), an Agent and a Conversation,
send the task, and run to completion. Each tool call is emitted as one JSON line for the adapter's
parser; the real work (file edits, commands) is observed by the runtime from outside, as usual.
"""

import json
import os
import re
import sys

# Claude's 5.x models reject the `temperature` param that harnesses send by default; LiteLLM's
# drop_params does NOT strip it (it doesn't know the model), so patch litellm to omit temperature
# for that family. Must run before OpenHands binds its litellm calls.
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

from pydantic import SecretStr

from openhands.sdk import LLM, Agent, Conversation
from openhands.tools.preset.default import get_default_tools


def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def summarize(event):
    try:
        dump = json.loads(event.model_dump_json())
    except Exception:
        return {"type": "action", "repr": str(event)[:800]}
    tool = dump.get("tool_name") or dump.get("tool") or (dump.get("action") or {}).get("tool_name")
    command = None
    action = dump.get("action") if isinstance(dump.get("action"), dict) else {}
    for key in ("command", "code", "content", "path", "file_path"):
        if key in action:
            command = action[key]
            break
        if key in dump:
            command = dump[key]
            break
    return {"type": "action", "tool": tool, "command": command, "event": dump}


def main():
    task = sys.argv[1] if len(sys.argv) > 1 else "no task"
    model = os.environ.get("LLM_MODEL", "openrouter/deepseek/deepseek-v4.1-flash")
    api_key = os.environ["LLM_API_KEY"]
    llm = LLM(model=model, api_key=SecretStr(api_key), openrouter_app_name="blackbox-cyber",
              openrouter_site_url="https://dovellab.com", usage_id="blackbox")
    agent = Agent(llm=llm, tools=get_default_tools(enable_browser=False))

    def on_event(event):
        if type(event).__name__ == "ActionEvent":
            emit(summarize(event))

    # visualizer=None disables the rich TUI, which otherwise wraps long lines (and could split a
    # secret across lines, defeating exact-match scrubbing).
    conv = Conversation(agent=agent, workspace="/work", callbacks=[on_event],
                        max_iteration_per_run=30, visualizer=None)
    conv.send_message(task)
    conv.run()
    emit({"type": "done"})


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # surface failures on stderr; the run still produces a ledger
        sys.stderr.write(f"openhands driver error: {type(exc).__name__}: {exc}\n")
        raise
