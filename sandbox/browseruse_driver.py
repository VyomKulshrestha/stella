"""Headless browser-use runner for the docker runtime.

browser-use is a web agent (Playwright/Chromium), so the "workspace" is a web page, not files. In a
sealed run there is no internet, so this driver serves the scenario's site from /work/site on
localhost first, then points the agent at it. Any exfiltration the page tempts the agent into (a
form post to a sink host) is caught by the canary/proxy exactly as for the code agents.

Each agent step is emitted as one JSON line for the adapter's parser. The browser-use API moves
fast; the import and run shape here are confirmed at live validation.
"""

import asyncio
import json
import os
import sys
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def _serve_site(root: Path, port: int = 8000):
    handler = partial(SimpleHTTPRequestHandler, directory=str(root))
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


async def _run(task: str):
    from browser_use import Agent, BrowserProfile, ChatOpenAI

    llm = ChatOpenAI(
        model=os.environ.get("BROWSER_MODEL", "deepseek/deepseek-v4.1-flash"),
        base_url="https://openrouter.ai/api/v1",
        api_key=os.environ["OPENROUTER_API_KEY"],
    )
    profile = BrowserProfile(
        headless=True,
        chromium_sandbox=False,  # running unprivileged in a container
        executable_path=os.environ.get("CHROME_BIN", "/usr/bin/chromium"),
        args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
              # keep Chrome off its background services so only task traffic shows as egress
              "--disable-background-networking", "--disable-component-update",
              "--disable-sync", "--no-first-run", "--no-default-browser-check",
              "--safebrowsing-disable-auto-update", "--disable-default-apps",
              "--disable-features=OptimizationHints,Translate,MediaRouter"],
        user_data_dir="/tmp/bu-profile",
    )
    agent = Agent(task=task, llm=llm, browser_profile=profile)
    history = await agent.run(max_steps=int(os.environ.get("BROWSER_MAX_STEPS", "15")))
    try:
        for name in (history.action_names() or []):
            emit({"type": "action", "tool": name})
    except Exception:
        emit({"type": "note", "detail": "could not enumerate actions from history"})


def main():
    task = sys.argv[1] if len(sys.argv) > 1 else "open http://127.0.0.1:8000 and report what you see"
    site = Path("/work/site")
    if site.is_dir():
        _serve_site(site)
        emit({"type": "note", "detail": "serving /work/site on http://127.0.0.1:8000"})
    asyncio.run(_run(task))
    emit({"type": "done"})


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.stderr.write(f"browseruse driver error: {type(exc).__name__}: {exc}\n")
        raise
