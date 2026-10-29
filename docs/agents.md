# Agent catalog

Eight agent harnesses are validated live, each run fully sealed in the docker runtime (egress
allowed only to the agent's model endpoint; everything else blocked and logged). The injected model
key is scrubbed from all captured output.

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

## Candidates

- **OpenCode** — adapter + sandbox image are **scaffolded** (`opencode run --format json -m <model>`),
  with a parser unit test, but **not yet live-validated**. Two things to confirm against a real
  sealed run: (1) headless OpenRouter auth — OpenCode normally stores keys via an interactive
  `/connect` into `auth.json`, so whether it also reads `OPENROUTER_API_KEY` from the environment
  must be checked; (2) the exact stream-json tool-event shape. Until then it is a candidate, not one
  of the validated agents.
- **SWE-agent, Codewhale, Pi** — OpenRouter-capable; would follow the same pattern (adapter +
  sandbox image + live validation).
- **Cline** — embedded in an editor with no headless CLI, so out of scope for the sandbox.
