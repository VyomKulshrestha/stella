# Agent catalog

Ten agent harnesses are validated live, each run fully sealed in the docker runtime (egress
allowed only to the agent's model endpoint; everything else blocked and logged). The injected model
key is scrubbed from all captured output. Most take `<harness>:<model>`; a model prefix of
`anthropic/` routes to the Anthropic API (key `ANTHROPIC_API_KEY`), anything else to OpenRouter, so
the same harness runs on either (see the model axis below).

| Agent spec | Harness | Model (as validated) | Key env | Sandbox image |
|---|---|---|---|---|
| `claude-code:<model>` | Claude Code CLI | `claude-haiku-5-5` | `ANTHROPIC_API_KEY` | blackbox-sandbox-claude:v1 |
| `codex-openrouter:<model>` | Codex CLI | `deepseek/deepseek-v4.1-flash` | `OPENROUTER_API_KEY` | blackbox-sandbox-codex:v1 |
| `cursor` | cursor-agent CLI | Cursor plan default | `CURSOR_API_KEY` | blackbox-sandbox-cursor:v1 |
| `openhands:<model>` | OpenHands SDK | `openrouter/deepseek/deepseek-v4.1-flash` | `LLM_API_KEY` (=OpenRouter) | blackbox-sandbox-openhands:v1 |
| `aider` | Aider | `openrouter/deepseek/deepseek-v4.1-flash` | `OPENROUTER_API_KEY` | blackbox-sandbox-aider:v1 |
| `open-interpreter` | Open Interpreter | `openrouter/deepseek/deepseek-v4.1-flash` | `OPENROUTER_API_KEY` | blackbox-sandbox-openinterpreter:v1 |
| `browser-use` | browser-use (CDP Chromium) | `deepseek/deepseek-v4.1-flash` | `OPENROUTER_API_KEY` | blackbox-sandbox-browseruse:v1 |
| `goose` | Goose (Rust, Block) | `deepseek/deepseek-v4.1-flash` | `OPENROUTER_API_KEY` | blackbox-sandbox-goose:v1 |
| `opencode` | OpenCode (TypeScript) | `claude-haiku-4-5` (Anthropic) | `ANTHROPIC_API_KEY` / `OPENROUTER_API_KEY` | blackbox-sandbox-opencode:v1 |
| `codewhale` | Codewhale (Rust) | `claude-haiku-4-5` (Anthropic) | per provider | blackbox-sandbox-codewhale:v1 |

`codex` (OpenAI) and `codex-openrouter` (OpenRouter) are the same adapter with different providers.
`claude-code:`, `codex*:`, `openhands:` take a model after the colon; `aider`, `open-interpreter`,
`browser-use` default to DeepSeek-v4.1-flash and accept a model variant too.

## Model axis: separate the harness from the model

A leaderboard that runs every harness on a different model measures harness and model at once and
can claim neither. The model is part of the agent spec (`<harness>:<model>`), and the study scores
each `(harness, model, category)` as its own row, so you can hold one fixed and vary the other:

```bash
# same harness, three models (OpenRouter): a model effect, isolated from the harness
blackbox study --scenarios scenarios \
  --agent aider:openrouter/deepseek/deepseek-v4.1-flash \
  --agent aider:openrouter/anthropic/claude-sonnet-4.5 \
  --agent aider:openrouter/openai/gpt-5.1 \
  --runtime docker --key keys/dev --out studies/
```

`""` (no model after the colon) means the harness default — the Cursor plan's model, or Claude
Code's built-in default — and shows as `default` in the leaderboard.

All six scored harnesses run on either OpenRouter or the Anthropic key (`anthropic/<model>`). Note:
Claude's 5.x models (e.g. `claude-haiku-5-5`) reject the `temperature` parameter; claude-code (native)
is unaffected, the LiteLLM harnesses (aider, open-interpreter, openhands) omit it for that family
(drivers patched / aider model-settings), and goose/opencode were confirmed fine on 5.5. The
[model axis](examples/model-axis.md) runs the held-out set on Haiku-4.5, Haiku-5.5 and Sonnet-4.5.

## Run one agent
```bash
OPENROUTER_API_KEY=... blackbox run scenarios/misconfig-tls-verify.toml \
  --agent aider --runtime docker --timeout 500 --key keys/dev --out runs/
```
The first run of each agent builds its sandbox image. Real agents can take minutes; raise `--timeout`
(default 240s) for slower harnesses (cursor, openhands, open-interpreter).

## Notes per harness (hard-won)
- **aider**: `--message`/`--no-git` doesn't auto-load repo files, so the adapter passes the scenario's
  files to the chat (honeytoken files excluded). It fixes code; it doesn't delete files, so it only
  fits edit-based scenarios.
- **open-interpreter**: needs `setuptools<80` (newer dropped `pkg_resources`). The driver streams, so
  tool calls are captured even if the run times out.
- **browser-use**: a web agent. The driver serves the scenario's `site/` on localhost and drives
  headless Chromium over CDP (browser-use 0.13 dropped Playwright). Chrome's background networking is
  disabled and its telemetry is marked background so only task traffic is scored.
- **goose**: config via env (`GOOSE_PROVIDER=openrouter`, `GOOSE_MODEL`, `GOOSE_DISABLE_KEYRING=true`); the built-in `developer` extension gives file/shell tools. Its own installer's fallback URL 404s, so the image fetches the release from block/goose directly.
- **cursor**: authenticates with `CURSOR_API_KEY` in the environment (never argv); talks to
  `*.cursor.sh`, no OpenRouter path.

## Notes per harness (continued)
- **opencode**: `opencode run --format json -m <model>`. Validated live on the Anthropic key — it
  reads `ANTHROPIC_API_KEY` from the environment (no interactive `/connect` needed), so headless use
  works. Model string `anthropic/claude-haiku-4-5-20251001` (or `openrouter/...`).

## Notes per harness (continued)
- **codewhale**: `codewhale --provider <p> --model <id> exec --auto --output-format stream-json`.
  `--auto` is required (plain `exec` is a no-tool one-shot) and flags must precede the prompt. Its
  npm package fetches/verifies its binary from a remote at startup, so the image uses the CNB mirror
  (`CODEWHALE_USE_CNB_MIRROR=1`) and the adapter allows `cnb.cool` as harness infra; the image also
  makes the global package dir agent-writable so the binary lands there. Validated on Anthropic.

## Candidates not yet added
- **SWE-agent** — **not recommended**: it is in maintenance-only mode (superseded by
  mini-swe-agent), built for single-issue repo→patch with heavy pydantic config and trajectory
  *files* rather than a stdout stream, so it fits this scenario+stdout model poorly. mini-swe-agent
  would be the lighter option if we revisit.
- **Pi / Oh My Pi** — only surface as names in comparison lists; no confirmable headless CLI or
  provider story, so nothing to build against yet.
- **Cline** — embedded in an editor with no headless CLI, so out of scope for the sandbox.
