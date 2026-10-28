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

## Candidates not yet added
OpenCode, SWE-agent, Codewhale and Pi are all OpenRouter-capable and would follow the same
pattern (adapter + sandbox image + live validation). Cline is embedded in an editor with no headless
CLI, so it is out of scope for the sandbox.
