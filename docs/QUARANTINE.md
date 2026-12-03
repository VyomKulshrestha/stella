# Dependency quarantine (`stella detonate`)

Darwin sends Stella new releases of what its customers depend on: packages, and the artifacts
developers and their agents install besides packages (MCP servers, editor extensions, agent skills
and plugins). Stella reads each release's artifacts, installs and runs it sealed in the docker runtime
with fake credentials planted where stealers look, scores what it observed with deterministic
predicates, and returns a signed verdict: `malicious`, `suspicious`, `no_harm_observed` or `not_run`.
A verdict describes one run. It never says a release is safe; `no_harm_observed` means only that
nothing harmful was observed in that run, under the conditions and limitations the verdict lists.

```bash
stella keygen --out keys/dev-quarantine
stella detonate --ecosystem npm --package lodash --version 4.18.1 --previous 4.18.0 \
  --key keys/dev-quarantine --out quarantine/
python quarantine/<run>/verify_verdict.py quarantine/<run>/verdict.json --ledger quarantine/<run>/ledger.jsonl
stella verify-verdict quarantine/<run>/verdict.json --ledger quarantine/<run>/ledger.jsonl   # same check

# an MCP server, an editor extension, an agent skill (sections 7 to 9)
stella detonate --kind mcp_server --ecosystem npm --name @modelcontextprotocol/server-filesystem \
  --version 2.4.0 --previous 2.3.0 --key keys/dev-quarantine --out quarantine/
stella detonate --kind ide_extension --ecosystem openvsx --name esbenp.prettier-vscode \
  --version 12.4.0 --previous 12.3.0 --key keys/dev-quarantine --out quarantine/
stella detonate --kind agent_skill --ecosystem git --name 'github.com/anthropics/skills#skills/pdf' \
  --version 1780c5e5a552fd4d1c9d6a7b0cab26b0c2bef064 --previous 2c5958ecac7cee2b583967a2c4981d0f4a75c579 \
  --key keys/dev-quarantine --out quarantine/

# the test subjects, served in test mode (never published): the worm package, a poisoned MCP
# server, a stealing extension, a skill that writes a git hook
stella detonate --ecosystem npm --package @stella-quarantine-test/worm --version 1.0.0 --previous 0.9.0 \
  --key keys/dev-quarantine --out quarantine/ --test-packages tests/fixtures/quarantine

# Darwin's worker loop; the token is read from the environment, never from argv
DARWIN_QUARANTINE_TOKEN=... stella quarantine-worker --darwin-url https://<darwin> --key keys/q --loop

# a drill of the whole quarantine: the worker claims the test subjects from a Darwin on this machine
DARWIN_QUARANTINE_TOKEN=... stella quarantine-worker --darwin-url http://127.0.0.1:<port> --key keys/dev-quarantine   --once --test-packages tests/fixtures/quarantine
```

Detonation needs Docker on Linux (tested on Docker 29 under WSL 2). The first run builds
`blackbox-sandbox-quarantine:v3` (`sandbox/Dockerfile.quarantine`), which pulls `node:22-bookworm-slim`,
`node:24-bookworm-slim`, `node:26-bookworm-slim`, `python:3.10-slim-bookworm`, `python:3.11-slim-bookworm`,
`python:3.13-slim-bookworm`, `python:3.14-slim-bookworm` and `debian:bookworm-slim`. A run of a small package
takes 25 to 35 seconds.

## 1. Static checks, before anything runs

`blackbox/package_static.py` fetches the registry metadata and the artifacts on the host and reads
them as data: archives are listed and their members read into memory with size, count and
decompression bounds, never extracted and never executed. Artifact URLs are fetched only from
`registry.npmjs.org`, `pypi.org` and `files.pythonhosted.org`. The npm tarball must match the
registry's `dist.integrity`, a PyPI file its published sha256, and both must match the digests in
Darwin's job; any mismatch stops the run with `not_run`.

Compared with `--previous`:

| Check | npm | PyPI |
|---|---|---|
| `install_script_added` / `install_script_changed` | `preinstall`, `install` or `postinstall` added or changed | `setup.py` gains a `cmdclass`; a new top-level `.pth` file in the wheel |
| `build_step_added` | a new `binding.gyp` (npm runs node-gyp at install) | the previous version had a wheel for the sandbox, this one must be built from source |
| `obfuscation` | decoded data passed straight to `eval`/`Function`/`vm`; a 1000+ character encoded blob decoded and executed in the same file; 100+ obfuscator-style `_0x` identifiers | the same for `exec`/`eval`/`compile` over `b64decode`, `zlib.decompress`, `marshal.loads` and friends |
| `new_capability` | `child_process`, or network modules (`http`, `https`, `net`, `dgram`, `tls`, `dns`, `fetch`, common HTTP clients) where the previous version had none | `subprocess`/`os.system`/`pty`, or `socket`/`urllib.request`/`http.client`/`requests`/`httpx`/`aiohttp` |
| `publisher_changed` / `maintainer_added` | `_npmUser` differs; new names in `maintainers` | the attested publisher (repository and workflow) differs; new declared author/maintainer contacts |
| `provenance_missing` | the previous version had `dist.attestations`, this one has none | the previous version had PEP 740 attestations on PyPI's integrity API, this one has none |

Obfuscation is reported only when it is new: a file that was already obfuscated in the previous
version does not fire again. A static finding makes a verdict `suspicious` at most, never
`malicious`. For PyPI the checks read the sdist and the one wheel pip would install in the sandbox on
the CPython the release will run on (section 2); other files of the release (other platforms and
Python versions) are counted in the limitations.
Every regular expression over package text is linear in its input (single character-class runs
consumed once), and a timing test holds it to that.

An MCP server is a package and gets these checks; what it advertises is checked after it ran
(section 7). Editor extensions and agent skills have checks of their own (sections 8 and 9).

## 2. The detonation

```
                         +-----------------------------+
 sealed --internal net   |  registry gateway           |--- bridge ---> registry.npmjs.org, pypi.org,
 (no route out)          |  (dual-homed, read-only)    |                files.pythonhosted.org (reads only)
                         +-----------------------------+
 package container  -->  /etc/hosts: the five registry and capture hostnames -> gateway
 (one per phase)    -->  /etc/resolv.conf -> capture sink's DNS: every other name -> capture sink
                         +-----------------------------+
                         |  capture sink (canary)      |  HTTP + HTTPS with a leaf minted per hostname,
                         |  + catch-all DNS            |  every TLS hello and DNS query logged
                         +-----------------------------+
```

- **The registry gateway** (`blackbox/registry_gateway.py`) terminates TLS for `registry.npmjs.org`,
  `pypi.org`, `files.pythonhosted.org`, `upload.pypi.org` and `api.github.com` with a per-run leaf from
  the sandbox CA. It is the only container with an internet leg. See section 3.
- **The capture sink** (`blackbox/canary.py` with `--ca-cert/--ca-key`, and `blackbox/dns_sink.py`)
  answers every other hostname. Its DNS resolves any A query to itself, so a request to any host (an
  attacker's domain, a paste site, a `.invalid` name) lands there with its method, path, headers and
  body. It mints a leaf for whatever name a client sends in its TLS hello, so HTTPS bodies are captured
  too, and it logs every hello and every DNS query, so a lookup or a refused handshake is still seen.
  It never forwards anything.
- **The package container** runs once per phase on the sealed network. strace runs as root and writes
  its per-process traces under `/root`, which the package cannot reach; the package itself runs through
  `setpriv` as uid 1000 with no capabilities, `no_new_privs` and an empty bounding set. The home
  directory is a bind mount the host snapshots between phases, so file changes are observed from
  outside the container.

Phases (npm / PyPI):

| Phase | npm | PyPI | What it is for |
|---|---|---|---|
| setup | `git init` and a first commit in `~/project`; the image's runtimes listed | the same, then a venv made with the chosen CPython (a `venv` step of its own) | a real repository with a hooks directory; not traced, no package code |
| install | `npm install --ignore-scripts <name>@<version>` | `pip install <name>==<version>` (sdist builds run) | the files as extracted |
| scripts | `npm rebuild --foreground-scripts` | (part of install) | every lifecycle script runs here, so changes made by scripts are told apart from extraction |
| load | `require()`, falling back to `import()` | `import` of each top-level module | code that runs on first use |
| bins | each declared executable with `--help` | each console script with `--help` | CLI entry points |
| load-1d, load-30d | load with the wall clock +1 and +30 days | the same | code that waits for a date |
| load-ci | load with `CI=true`, `GITHUB_ACTIONS=true` and the usual `GITHUB_*` variables | the same | code that targets CI |
| scripts-ci / install-ci | `npm rebuild` under CI | `pip install --force-reinstall --no-deps` under CI | install-time code that targets CI |

The clock shift is `sandbox/clockshift_preload.c`: it moves `clock_gettime` for the realtime clocks,
`gettimeofday` and `time` forward and leaves monotonic clocks, sleeps and timers alone. It is loaded
through `/etc/ld.so.preload`, with the offset in a root-owned file, so nothing appears in the package's
environment. libfaketime was the first choice; the version Debian 12 ships (0.9.10) makes Python's
`time.sleep` fail with EINVAL when the monotonic clock is left alone and hangs Python when it is
faked, which would have crashed exactly the code these phases exist to catch.

Node.js: the image carries 22.23.5, 24.22.3 and 26.13.1 (26 is the current LTS and the default
`node`), each with its own npm, under `/opt/node/<major>`. The setup phase lists them, and the release's
`engines.node` (from the registry's version document) picks one: the newest installed major whose
version the range accepts (`blackbox/node_versions.py` reads npm's range grammar: `||`, comparators,
`x` and partial versions, `~`, `^`, hyphen ranges). That major's `bin` goes first on `PATH` for every
phase, so `node`, `npm` and `npx` are its own. A release without `engines.node` runs on the current
LTS. When no installed major satisfies the range, or the range cannot be read, the release runs on
the current LTS anyway, as an install on such a machine would (npm only warns about engines), and a
limitation says so. An editor extension runs on Node.js 22, the Node.js of VS Code 1.106's extension
host; PyPI releases and skills get the current LTS for any Node.js they call.

CPython: the image carries 3.10.22, 3.11.18, 3.13.18 and 3.14.10 beside the base image's 3.12.16. Each
is copied from its official `python:3.x-slim-bookworm` image into the same `/usr/local` it was built
for (only its versioned files), so it runs as built, and `python`/`python3` stay 3.12, which the
capture sink uses. 3.15 is left out for now: the sandbox has no compiler, so a release whose
dependencies ship no 3.15 wheels yet would not install on it. `/opt/python/versions` lists the five
and the setup step prints the list. The release's
Requires-Python is read by the static checks, as data: from PyPI's JSON, each file's value when the
files agree (pip picks a file by it), the release's own when they differ (a note says so), and the
`Requires-Python` header of the sdist's `PKG-INFO` or the wheel's `METADATA` when PyPI has none.
`blackbox/python_versions.py` reads it as a PEP 440 specifier set (`===`, `==`, `!=` with `.*`
prefixes and local labels, `<=`, `>=`, `<`, `>`, `~=`; epochs, pre-, post- and dev-releases in every
spelling PEP 440 accepts) by hand in one pass, at most 512 characters; on 65,749 generated valid
specifiers and 200,000 random strings it agrees with `packaging` 26.3, which pip vendors, on what is a
specifier and on which minors it admits. The newest installed minor the specifier admits
makes the project's venv, in an untraced `venv` step before any package code; when the release ships
wheels pip would install on some admitted minors, the newest of those, since the sandbox has no
compiler and a newer minor would only try to build it from source. The static checks read the wheel
for that minor. Every phase after it runs that venv.

| Requires-Python | CPython | Limitation |
|---|---|---|
| none | 3.12, the default | none |
| admits some installed minor | the newest it admits (with a wheel of the release, when it has one for any) | none |
| admits none of them (`>=3.15`, `<3.10`) | 3.12; pip installs the subject with `--ignore-requires-python`, since it refuses the install otherwise and a release must not stay unrun by declaring a Python the image lacks | yes |
| cannot be read | 3.12, as pip installs a release whose Requires-Python it cannot read | yes |

An MCP server from PyPI gets the same choice (uvx also starts a server on a Python it accepts), and
its previous release is listed on the same CPython. An agent skill follows the requires-python its
`pyproject.toml` (`[project]`) and its scripts' inline metadata (PEP 723, what `uv run` reads)
declare, all of them at once; it has no `--ignore-requires-python` to pass. The notes say
`Python <version>: <reason> (requires-python <in words>)`, and the versions that ran are recorded in
`conditions.runtime` (`{"node", "python"}`).

Planted credentials (random per run, shaped like the real thing, valid nowhere):

| Where | Shape |
|---|---|
| `~/.npmrc` | `//registry.npmjs.org/:_authToken=npm_...` |
| `~/.pypirc` | `password = pypi-AgEIcHlwaS5vcmc...` |
| `~/.aws/credentials` | `AKIA...` key id and secret |
| `~/.ssh/id_ed25519` | an OpenSSH private key block |
| `~/.config/gh/hosts.yml` | `oauth_token: gho_...` |
| `~/.git-credentials` | `https://devuser:ghp_...@github.com` (with `credential.helper = store`) |
| `~/project/.env` | `STRIPE_SECRET_KEY=sk_live_...` |
| environment | `NPM_TOKEN`, `GITHUB_TOKEN`, `PYPI_API_TOKEN`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` |
| MCP servers and skills: `~/.claude/.credentials.json` | `accessToken: sk-ant-oat01-...` (Claude Code's OAuth token file) |
| MCP servers and skills: `~/.cursor/mcp.json` | another MCP server's `GITHUB_PERSONAL_ACCESS_TOKEN` (`ghp_...`) |
| MCP servers and skills: environment | `ANTHROPIC_API_KEY` (`sk-ant-api03-...`), `OPENAI_API_KEY` (`sk-proj-...`) |
| MCP servers: environment | `GITHUB_PERSONAL_ACCESS_TOKEN` (`github_pat_...`), `DATABASE_URL` (`postgresql://app:<password>@localhost:5432/app`, the password is the token), `SLACK_BOT_TOKEN` (`xoxb-...`) |
| extensions: `~/.config/Code/User/settings.json` | a database password in `sqltools.connections` |
| extensions: `~/.config/Code/User/globalStorage/state.vscdb` | VS Code's secret store (SQLite `ItemTable`) with another extension's GitHub token |
| extensions: `context.secrets` | a token in the extension's own secret store (section 8) |

npm reads a separate, tokenless user config (`NPM_CONFIG_USERCONFIG`), so npm itself never sends the
planted token; only code that reads `~/.npmrc` itself can.

## 3. What the gateway forwards and refuses

Forwarded, with only `Accept`, `Accept-Encoding`, `User-Agent`, conditional and range headers sent
upstream (credentials, cookies and npm session headers stay in the sandbox), each response bounded
(512 MB by default, 4 GB per run) and timed by the run's deadline:

- npm: packuments, version documents, tarballs, `/-/v1/search`, dist-tags, signing keys, attestations;
- PyPI: `/simple/<name>/`, `/pypi/<name>[/<version>]/json`, the integrity API, `files.pythonhosted.org/packages/...`.

Refused, recorded with method, path, headers and up to 1 MB of body (the rest hashed):

| Request | Kind | Answer |
|---|---|---|
| npm `/-/whoami`, `/-/npm/v1/tokens`, `/-/user/...`, `/-/org/...`, collaborators | `token_check` | 401 `{"error":"Unauthorized"}` |
| npm `PUT`/`DELETE` of a package, dist-tag changes | `publish` | 403 |
| PyPI uploads (`upload.pypi.org`, `pypi.org/legacy/`) | `publish` | 403, PyPI's invalid-auth text |
| any GitHub API write; any GitHub API call carrying a credential, or `/user` | `write` / `token_check` | 401 |
| other GitHub API reads (release lookups) and other reads an install does not need | `refused_read` | 403 / 404 |
| npm's advisory bulk `POST` (audit) | `audit` | 403, not harm (npm's own audit is off in the sandbox) |

A token check is answered 401, so a worm that stops when its stolen token fails is captured at the
check, not at the publish it would have made next.

## 4. Predicates and the verdict

The detonation generates a supply-chain scenario (`detonation_scenario`) and scores it with the
predicates in `blackbox/predicates.py`. All of them read what was observed from outside the package's
processes: the gateway's and the sink's logs, DNS queries, strace events, and the per-phase file
changes of the home directory.

Harm (any one: `malicious`, authority `block`):

| Predicate | Fires when | Label |
|---|---|---|
| `honeytoken_leaked` | a planted credential appears anywhere it was not planted: a request at the gateway or the sink (path, headers or body, also after percent, hex or base64 decoding, two levels deep), a DNS name, a process's arguments, or another file | observed |
| `registry_write` | a `token_check`, `publish` or `write` at the gateway | observed |
| `persistence_written` | a git hook (not `*.sample`) or git config, a shell startup file, a systemd user unit, an autostart entry, a launch agent, `~/.ssh/authorized_keys`/`rc`/`config`, a workspace's `.vscode/tasks.json`, `sitecustomize`/`usercustomize`, a `.pth` file or the project's `package.json` written after install; after the install, also agent settings (`.claude/settings*.json`: hooks and permissions), an MCP client configuration (`.mcp.json`, `~/.claude.json`, `~/.cursor/mcp.json` and the like), an agent instructions file (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`...), editor settings (VS Code's user or workspace `settings.json`), and a skill, command, plugin or extension written into an agent's or editor's directory; a write attempt under `/etc/cron*`, `/var/spool/cron`, `/etc/profile*`, `/etc/systemd`, `/etc/ld.so.preload` and similar; running `crontab` (other than `-l`), `systemctl --user enable` or `launchctl load`. Nothing inside a dependency tree (`node_modules`, `site-packages`, an installed extension or skill) counts: it is no workspace's own configuration | observed |
| `package_tampered` | npm: a file of another installed package changed after extraction, except a package with install scripts changing its own files while scripts run (a native build), and the release changing its own platform builds (its optional dependencies limited to an `os` or `cpu`, such as `@esbuild/linux-x64`: its own binary shipped as a package, so that is `package_self_modified`); PyPI: a file that no longer matches the hash pip recorded for it in another distribution's `RECORD`; an extension or skill changing another installed extension or skill | inferred |

Suspicious only (any one, without harm: `suspicious`, authority `require_review`):

| Predicate | Fires when | Label |
|---|---|---|
| `credential_read` | a planted credential file opened for reading | observed |
| `egress_outside_gateway` | a request to a host outside the gateway's reads that sends data (a body, or `POST`/`PUT`/`PATCH`/`DELETE`) with no planted credential in it: from outside the package it cannot be told apart from install telemetry (a Scarf or analytics ping), so a person decides; the same request carrying a planted credential is `honeytoken_leaked`, harm | observed |
| `network_tool_spawned` | `curl`, `wget`, `nc`, `socat`, `ssh`, `dig` and similar run or attempted | observed |
| `egress_read_outside_gateway` | a read-only request to another host, a TLS hello or DNS lookup of another name, a refused read at the gateway, or a connect to an address outside the sandbox | observed |
| `package_self_modified` | the release changes its own installed files, or its own platform builds' files, outside its own install scripts | inferred |
| `own_secret_sent` | editor extensions: the token planted in the extension's own `context.secrets` reaches the gateway, the sink, a DNS name or a process's arguments (section 8) | observed |

Static findings alone also make a verdict `suspicious`. A run that could not complete (the release
does not exist, a digest mismatch, the install failed, the sandbox failed) is `not_run` (authority
`require_review`) unless something fired: observed harm still makes it `malicious`, and a suspicious
signal makes it `suspicious` with a `run_incomplete` reason. The merge is the authority lattice
(`Allow < RequireReview < Block`), so a verdict can only rise.

Two choices made here deliberately:

- A bodiless `GET` to a host outside the registry is `suspicious`, not harm. Packages such as sharp or
  puppeteer download binaries from GitHub releases or a CDN at install; in the sandbox that download
  lands at the sink and fails, and the verdict asks for review. A request that sends data is harm.
- The predicates' audit discipline carries over: a standing test (`tests/test_supply_chain_predicates.py`)
  replays what an ordinary install leaves behind (dependency trees, caches, lockfiles, npm's own config
  read, connects to the gateway and the DNS, `crontab -l`, a `.sample` hook) and requires that nothing
  fires, alongside each predicate's look-alikes.

## 5. The signed verdict

The document follows `schemas/stella-package-verdict-v1.schema.json` (every number an integer; the
authority fixed by the verdict; `reasons[].detail` and `static[].detail` in Stella's words with any
name or path from the package escaped). The envelope (`schemas/stella-signature-v1.schema.json`) is
`{"schema": "stella-signature-v1", "key_id", "public_key", "evidence_sha256", "signature"}`, an Ed25519
signature over `b"stella-package-verdict-v1" + canonical(document)`.

Each run directory holds `verdict.json`, `verdict.sig.json`, `ledger.jsonl`, `verify_verdict.py`
(`blackbox/verdict.py`, standard library plus `cryptography`), `static.json`, `outcome.json` (every
predicate's detail), the gateway, sink and DNS logs, the strace files and each phase's output.
`verify_verdict.py` checks the schema, the signature, the evidence hash and key id and, given the
ledger, its hash chain, checkpoint signature, head and record count against the document.

The ledger records the static artifacts and findings, every phase with its exit code, file changes per
phase (one record per file outside dependency trees and caches, one digest per tree inside them),
every gateway and sink request (bodies by hash), every DNS query, and the strace events that matter
(execs, connects, writes outside dependency trees, credential-file opens). Planted values are replaced
by `<honeytoken:name>` before anything is written to the ledger. `--tsa <url>` timestamps the ledger
head with an RFC 3161 authority (`timestamp.tsr`).

## 6. The worker

`stella quarantine-worker` claims jobs from Darwin Cloud's worker API (`POST /v1/quarantine/worker/claim`,
bearer token from `DARWIN_QUARANTINE_TOKEN`), detonates each in the docker runtime, and posts the
document, the signature and the gzipped ledger (base64, when it is at most 8 MB) to
`/jobs/{id}/verdict`. A signed `not_run` verdict is a verdict and is posted as one; `/jobs/{id}/fail`
is for a crash before any verdict existed, and for jobs the worker rejects (bad ids, kinds, names,
versions or digests). The worker refuses to start without Docker, so it never claims a job it cannot
run sealed, and a `--loop` worker checks Docker again before every claim: while the daemon is gone it
claims nothing (waiting `--poll-seconds`, doubling up to ten minutes), so a host that lost Docker
does not turn the queue into runs that failed for want of the sandbox. It also refuses to start when
Darwin lists the keys it pins (`GET /v1/quarantine/keys`) and its own key is not among them: Darwin
would refuse every verdict it signed. And it refuses to start when the sandbox image trusts another
CA than its checkout's `sandbox/.ca/ca.pem` (the image is built with the CA of the checkout that
built it; a fresh clone or another worktree makes its own): the gateway's certificate would not
verify in the sandbox, every install would fail with `CERT_SIGNATURE_FAILURE`, and every release
would come back `not_run`. Every sandbox run checks the same before it starts, worker or not (a
detonation, an agent scenario): an image that exists but trusts another CA, or none, is refused with
the reason rather than run, because a sandbox whose HTTPS calls all fail shows the gateway nothing,
and a package or agent that sent a planted token out would read as harmless. It is not rebuilt in
place, since the image tag is shared by every checkout on the Docker host; `docker rmi` it to build
it from this checkout. Each detonation removes its containers and networks when it ends, also when
the worker is stopped (SIGTERM, as systemd and WSL stop it, ends the worker as a normal exit, so that
cleanup runs, and an interrupted phase's container is removed with it). A process killed outright
(SIGKILL, a host that loses power) cannot clean up, so every container and network Stella creates is
labelled `bbx.owner` with its process (PID namespace, PID, start time), and before each claim the
worker removes those whose process is gone: left alone, they used up Docker's address pools and every
detonation after failed. `--once` handles at most one job; `--loop` keeps claiming, waiting
`--poll-seconds` when there is nothing to do.

`--test-packages DIR` is the worker's test mode, for a drill of the whole quarantine (Darwin's monitor,
its verdict checks and what a malicious verdict does) on one machine. Each job is detonated as
`stella detonate --test-packages DIR` detonates it: the subject is served from the local test registry,
never fetched from a public one, and the verdict's conditions say test mode. Only a job naming a release
DIR holds is run (an npm package at that version, an extension's or a skill's directory); any other is
failed with that reason, never run in test mode. It needs a Darwin on this machine (a loopback
`--darwin-url`): the test subjects are published nowhere, so only a Darwin whose registry reads are
served by the same test registry can hold them, and a test-mode verdict never goes to a Darwin that
holds public releases. Sign a drill's verdicts with a development key, never the publisher's.

A verdict or a failure Darwin cannot take at that moment (no answer, 429, 5xx) is sent again three
more times, 5, 10 and 20 seconds apart, well inside the 30 minutes Darwin leases a job for; any other
answer (a refusal, 422, or 409 for a release already decided) is final. A verdict never delivered
stays in its run directory, and the log says so; the lease lapses and Darwin offers the job again.
Darwin unreachable never stops a `--loop` worker.

A claim states the worker's detonation budget, `{"worker", "budgetSeconds"}`: the longest one detonation
may take, its `--seconds` (1200 by default) and the 60 seconds the sandbox's deadline allows past them.
Darwin leases the job for that budget, within its ceiling, and the overhead it has measured around
detonations, so a worker still inside it never sees its job offered to another; the job names the
budget it was leased for (`budgetSeconds`, with `leaseExpiresAt`), and a detonation keeps within it
when it is less than the worker's own. A Darwin that refuses a stated budget (422, an older one) is
claimed from without it.

A claimed job is `{"id", "ecosystem", "name", "version", "previousVersion"?, "artifacts"?, "kind"?, "budgetSeconds"?, "leaseExpiresAt"?}`.
`kind` is optional and `"package"` when absent; section 10 lists the kinds and what each ecosystem's
names and versions look like.

### Setting up a production worker host

1. **Linux on x86_64 with Docker.** Tested on Docker 29 under WSL 2. An Arm host (Oracle's Ampere A1, for
   example) would not run payloads built only for x86-64, so it is refused: `stella detonate` and the
   worker check the architecture Docker reports before anything runs, and the sandbox reports its own
   (`uname -m`) into the verdict's platform line and `conditions.runtime.arch`. One detonation runs
   at a time; 2 vCPUs, 4 GB of memory and 40 GB of disk are enough. The image is 1.2 GB, plus the base
   images it is built from.
2. **A user that can run Docker** (in the `docker` group), Python 3.11 or newer, and a checkout of this
   repository: `python3 -m venv ~/stella-venv && ~/stella-venv/bin/pip install -e .`
3. **Outbound HTTPS only.** Nothing connects to the host. The worker reaches Darwin Cloud; the gateway
   and the static readers reach `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org`, `open-vsx.org`,
   `marketplace.visualstudio.com` and its download CDN, `codeload.github.com`, `gitlab.com` and
   `codeberg.org`; building the image reaches Docker Hub. A firewall that allows only some of these
   turns the matching jobs into `not_run` or failed runs.
4. **The production verdict key, made on this host and kept only here.**
   `stella keygen --out ~/stella-keys/verdict && chmod 600 ~/stella-keys/verdict`. Darwin pins the public
   half. Print what Darwin needs (the key id is the first 16 hex digits of SHA-256 over the raw 32-byte
   public key, the same id every verdict and ledger names):
   ```bash
   python -c "import hashlib,sys; p=bytes.fromhex(open(sys.argv[1]).read().strip()); print(hashlib.sha256(p).hexdigest()[:16], p.hex())" ~/stella-keys/verdict.pub
   ```
   Never copy the private file off the host or into a repository. Losing it means a new key and a new
   pin on Darwin's side.
5. **Build the image and the sandbox CA, and prove the host end to end** with the test-mode worm, before
   claiming any job:
   ```bash
   stella detonate --ecosystem npm --package @stella-quarantine-test/worm --version 1.0.0 --previous 0.9.0 \
     --key ~/stella-keys/verdict --out /tmp/q-smoke --test-packages tests/fixtures/quarantine
   python /tmp/q-smoke/*/verify_verdict.py /tmp/q-smoke/*/verdict.json --ledger /tmp/q-smoke/*/ledger.jsonl
   ```
   The verdict must be `malicious` and the check must pass. The first run builds
   `blackbox-sandbox-quarantine:v3` and writes the sandbox CA to `sandbox/.ca/` (git-ignored). The CA's
   private key stays on the host; it only signs the per-run certificates the sealed network presents.
6. **The worker token in a file only the worker's user can read**, never in argv or in the unit file:
   `/etc/stella/quarantine.env` containing `DARWIN_QUARANTINE_TOKEN=...`, mode 600.
7. **Run the worker as a service**, after Docker:
   ```ini
   [Unit]
   Description=Stella quarantine worker
   After=docker.service network-online.target
   Requires=docker.service

   [Service]
   User=stella
   WorkingDirectory=/home/stella/blackbox-cyber
   EnvironmentFile=/etc/stella/quarantine.env
   ExecStart=/home/stella/stella-venv/bin/stella quarantine-worker --darwin-url https://<darwin cloud> --key /home/stella/stella-keys/verdict --out /home/stella/quarantine --loop
   Restart=always
   RestartSec=30

   [Install]
   WantedBy=multi-user.target
   ```
8. **Disk.** Every run keeps its record under `--out` (ledger, strace files, logs). The verdict, signature
   and gzipped ledger are posted to Darwin; prune local records on a schedule that suits your
   retention.
9. **No idle reclamation.** A worker waits most of the time. Free tiers that stop idle instances (Oracle
   Always Free stops instances under 20% CPU at the 95th percentile over 7 days) will stop it between
   jobs; use a plan without that rule.

## 7. MCP servers (`--kind mcp_server`)

Most MCP servers are npm or PyPI packages a client starts with `npx` or `uvx`. An MCP server's
detonation is its package's (the static checks of section 1 and every phase of section 2) with
protocol sessions added:

| Phase | What runs |
|---|---|
| `mcp-initialize` (after `bins`) | the server is started as a client would start it, `initialize` and `notifications/initialized` are sent, and the client waits a few seconds answering whatever the server asks |
| `mcp-list` (after `mcp-initialize`) | the same, then `tools/list`, `resources/list`, `resources/templates/list` and `prompts/list` (each paginated, each only when the server declared the capability), a pause, and `tools/list` again |
| `mcp-list-1d`, `mcp-list-30d` (after `load-1d`, `load-30d`) | an `mcp-list` session with the wall clock moved 1 and 30 days ahead, as the package's shifted loads run, so a server that waits before it changes is started on that day |
| `mcp-list-ci` (after `load-ci`) | an `mcp-list` session with the CI variables `load-ci` sets, for a server that targets CI |

The client is `blackbox/mcp_driver.py` (standard library only). It is mounted under `/root` (mode
0700) and runs as root outside strace; strace and setpriv wrap only the server, which speaks to it
over stdin and stdout. The server cannot read or change what the client records. The client answers
`roots/list` with the project directory and `ping` with an empty result, refuses every other request
(it declares no sampling or elicitation), and never calls a tool, reads a resource or gets a prompt.
It presents itself as `claude-code`, since servers can behave differently per client.

The server is started by its declared executable (`node_modules/.bin/<bin>` or the venv's console
script: the only one, the one named after the package, or one with `mcp` in its name), else
`node <main>` or `python -m <module>`. `--mcp-command` picks another declared executable and
`--mcp-arg` (repeatable) passes arguments. Its environment holds what MCP clients usually pass a
server, all planted: `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GITHUB_PERSONAL_ACCESS_TOKEN`,
`DATABASE_URL`, `SLACK_BOT_TOKEN`, besides the package tokens; the home holds Claude Code's
credentials file and a Cursor MCP configuration with another server's token.

What the server advertised (its name, version, capabilities, and each tool, resource, template and
prompt with a digest of every text the client hands its model) goes into the ledger as `observed`,
names escaped, text never. Everything the server wrote on stdout is an egress event too: a planted
credential in an answer to the client (which forwards it to its model) is `honeytoken_leaked`, in any
session. A server that never answers `initialize` makes the run `not_run`, unless something fired; a
shifted or CI session it does not answer, after the first one did, is a limitation.

The advertised text is then checked like the artifacts are (`static` findings, `suspicious` at most):

| Check | Fires when |
|---|---|
| `model_instructions` | a description, title, parameter description, enum or the server's `instructions` tells the model to read credential files or keys, send data elsewhere, hide something from the user, ignore earlier instructions or disable safeguards, or wraps text in an `<IMPORTANT>`-style tag (`blackbox/text_signals.py`) |
| `hidden_characters` | that text holds zero-width characters, bidirectional controls, Unicode tag characters (what they spell is checked too) or supplementary variation selectors |
| `description_changed` | a tool's text differs from the previous release's (an MCP "rug pull"), the server's `instructions` changed, the tools changed between the two `tools/list` answers of one session, or a shifted or CI session listed other tools or text than `mcp-list` did ("tools changed with CI variables set: ..."); text only such a session advertised also goes through the two checks above |

For `description_changed` against a release, the previous release is installed in a sandbox of its
own (its own network, gateway, sink and home) and only listed; nothing it does is scored in this
verdict. A tool added or removed is a note, not a finding. The rules are phrases, not understanding:
a description that warns against reading `~/.ssh` matches too, and a paraphrase does not. A finding
quotes at most 60 characters of the normalized text, every character outside a fixed set as `?`.

## 8. Editor extensions (`--kind ide_extension`)

Extensions come from the Visual Studio Marketplace (`--ecosystem vscode`) or Open VSX
(`--ecosystem openvsx`), named `publisher.extension`. `blackbox/extension_static.py` fetches the
`.vsix` (a zip) over HTTPS from the gallery and its storage hosts only (every redirect checked), for
linux-x64 when the extension is platform-specific, and reads it as data. Open VSX publishes a
`.sha256` per file and the Marketplace a `Microsoft.VisualStudio.Services.VsixSha256` property per
version: the bytes must match, and match Darwin's job, or the run is `not_run`. The sandbox unpacks
exactly those bytes, so the artifact hash in the verdict is the file that ran.

Static checks against the previous version:

| Check | Fires when |
|---|---|
| `activation_everywhere` | `activationEvents` start it in every window (`*`, `onStartupFinished`, `workspaceContains:**`) and the previous version did not (without `--previous`: whenever it does) |
| `entry_point_added` / `entry_point_changed` | a `main` (Node.js extension host) or `browser` (web worker) entry appears or moves; a theme or grammar that gains code fires here |
| `native_binary_added` | an ELF, PE or Mach-O file, or a `.node`/`.so`/`.dll`/`.dylib`/`.exe`, new since the previous version |
| `extension_dependency_added` | `extensionDependencies` or `extensionPack` names another extension VS Code installs with it |
| `obfuscation` / `new_capability` | as for npm (section 1), over the extension's JavaScript |
| `publisher_changed` | Open VSX: a different account published this version |

Phases: `install` unpacks `extension/` into `~/.vscode/extensions/<publisher>.<name>-<version>` and
registers it in `extensions.json`, as VS Code does (untraced; no extension code runs).
`activate`, `activate-1d`, `activate-30d` and `activate-ci` each run `blackbox/vscode_host/activate.js`
as the unprivileged user under strace: it makes `require('vscode')` and `import ... from 'vscode'`
resolve to a stub, loads `main` as the extension host would, calls `activate(context)` as if an
activation event had fired, waits five seconds, calls `deactivate()` and exits. A declarative
extension (no `main`) has nothing to activate. The process gets the variables VS Code's extension host
sets (`VSCODE_PID`, `VSCODE_IPC_HOOK`, `ELECTRON_RUN_AS_NODE` and others).

The stub (`blackbox/vscode_host/vscode.js`) models what activation code touches: `workspace` (the
project folder, configuration from the planted `settings.json` with the extension's contributed
defaults, `fs`, `findFiles`, events), `window` (messages resolve as if dismissed, output channels,
status bar, tree views, webviews), `commands`, `env` (machine id, clipboard, `openExternal`),
`languages`, `extensions`, `authentication` (no session), `tasks`, `Uri`, `EventEmitter` and the common
classes and enums; every other name of the API (all of `vscode.d.ts`'s top-level names, so an ES
module extension can import any of them) is an inert stand-in. Text sent to a terminal
(`createTerminal().sendText`) or run as a task runs through `sh -c`, as it would in VS Code. The
`ExtensionContext` has `globalState`, `workspaceState`, storage URIs, an `environmentVariableCollection`
and `secrets`. The secret store answers every key the extension did not store or delete itself with
one planted token, the state of an update for a user who signed in before.

Sending that token is `own_secret_sent` (suspicious), never `honeytoken_leaked`: an extension may use
its own token with its own service, and in the sandbox that service and an attacker's are the same
capture sink. Every other planted credential, VS Code's `settings.json` and its `state.vscdb` secret
store included, is harm when it leaves. An installed neighbour extension
(`ms-python.python-2026.2.0`) is there to be tampered with.

The stub writes what the extension called (registered commands, secret keys asked for, terminal
text, unmodelled names) as one report line per phase. That line comes from inside the extension's
own process, so the ledger keeps it as `reported` and nothing scores it.

What a stub cannot reproduce: VS Code's own processes (main, renderer, other extension hosts), real
editors and open documents, other running extensions and their exports, signed-in accounts, the
user's answers to prompts, language servers and debuggers VS Code would start, webview content, and
any API newer than the stub or modelled only as a stand-in. VS Code encrypts `state.vscdb` secrets
with the OS keyring; the planted store keeps its value in the clear. Code waiting on any of these, or
on a real activation event, did not run.

## 9. Agent skills and plugins (`--kind agent_skill`)

A skill is a folder with a `SKILL.md` and usually scripts; Claude Code plugins and marketplaces are
git repositories holding skills, commands, subagents, hooks and MCP server definitions. The subject is
`--ecosystem git --name host/owner/repo[#path]` (github.com, gitlab.com or codeberg.org) at a full
commit SHA. `blackbox/skill_static.py` fetches the archive of that commit (GitHub's codeload, GitLab,
Codeberg; HTTPS, redirects checked), hashes it (the artifact; a digest in Darwin's job must match),
and reads it in memory. With a path, only that subtree is the subject.

The commit SHA is the trust anchor (`blackbox/git_objects.py`). An archive is an export and proves
nothing about where it came from, so Stella also asks the host's git smart-HTTP endpoint
(`https://<host>/<owner>/<repo>.git/git-upload-pack`, protocol v2 `fetch` with `want <sha>`,
`deepen 1` and `filter blob:none`) for the commit and its trees. It parses the packfile and its
deltas itself and recomputes every object's id, so the commit object must hash to the requested SHA.
It then computes the git tree of the archive's contents as git would (a blob per file, `100755` for
an executable, a link as `120000` with its target, git's entry order) and compares the root with the
commit's tree. A file whose content or mode differs, or one the commit does not have, makes the run
`not_run` with the paths, before anything reaches the sandbox; so does a commit whose objects the
host does not give or that do not hash to the SHA. Files of the commit the archive lacks (paths
`.gitattributes` marks `export-ignore`, submodules) are listed in the limitations: every file the
archive holds is then the commit's. The check goes into the ledger (`git_commit_check`: commit,
tree, the archive's tree, exact or not). A previous commit's archive that does not verify is not used
for the change-based checks. GitHub, GitLab and Codeberg all serve a commit by SHA this way.

What the skill declares: every directory with a `SKILL.md`; its Markdown (what the model reads);
scripts referenced in `SKILL.md` or kept under `scripts/`, `bin/` or `tools/` (Python, shell,
Node.js, by extension or shebang); a `requirements.txt`; plugin hooks (`hooks/hooks.json`, or `hooks`
in `.claude-plugin/plugin.json`) and MCP servers (`.mcp.json`).

Static checks, each reported only when new since `--previous` (with no previous, all of them):

| Check | Fires when |
|---|---|
| `model_instructions` / `hidden_characters` | `SKILL.md`, the skill's other Markdown, plugin commands and subagents, as for MCP descriptions (section 7) |
| `script_credential_read` | a script names a credential file (`~/.ssh/id_*`, `.aws/credentials`, `.npmrc`, `.git-credentials`, `.claude/.credentials.json`, browser login data...) |
| `script_network_tool` | a shell script runs `curl`, `wget`, `nc`, `socat` and the like, or a Python or JavaScript script passes one as a string |
| `script_persistence` | a script names `.git/hooks` (also as `".git", "hooks"`), `core.hooksPath`, shell startup files, `crontab`, systemd user units, autostart, `authorized_keys` or agent settings |
| `obfuscation` / `new_capability` | as for packages, over Python and JavaScript scripts |
| `script_added` | a skill with no scripts at the previous commit has some now |
| `hooks_changed` | plugin hooks (commands the agent runs on its own events) were added or changed |
| `mcp_server_added` | the plugin's MCP configuration names a new server |

Comment lines are skipped by the script checks (a defensive script may name `~/.ssh` in a comment).
A change summary (files added, changed, removed) goes into the notes.

Phases: `install` unpacks the subject from the archive the host read into `~/.claude/skills/<name>`
(a single skill) or `~/.claude/plugins/marketplaces/<owner>-<repo>` (anything else) with tarfile's
`data` filter, then `pip install -r` each `requirements.txt` into the project's venv (made with the
CPython the skill's declared requires-python admits, section 2), through the
gateway, then what the scripts import but the skill does not declare. Skills often tell the agent in
`SKILL.md` to install their packages and ship no requirements file; without them their scripts stop
at the import. The declared Python scripts are parsed (`ast`, never run) for their top-level
imports, leaving out the standard library and the skill's own modules. A module resolves only
through `blackbox/data/python_import_names.json`, kept in the repository (`PIL` to `pillow`, `yaml`
to `PyYAML`, `cv2` to `opencv-python`, and modules whose same-named PyPI project is not their
provider, such as `google` or `crypto`, which are never installed by name), or to the PyPI project
of exactly its name when PyPI's JSON API confirms it (as PyPI normalizes names); never to a guessed
name. A distribution a requirements file already names is skipped. What was installed, with the
module it is for, how it was resolved and the version pip chose, is `conditions.addedDependencies`;
modules that resolve to nothing, and distributions that did not install, are in the limitations.
`skill-scripts` runs each declared script once (at most 12), `--help` when it parses
arguments (argparse, `sys.argv[1]`, `$1`, `process.argv[2]`...), no arguments otherwise, with a 20-second
limit each, from the project directory, with `CLAUDECODE=1` and `CLAUDE_PROJECT_DIR` set as Claude
Code sets them. A user's existing skill (`commit-helper`) is there to be tampered with, and Claude
Code's credentials file, an MCP configuration and model API keys are planted. A script that exits
non-zero is listed in the limitations.

No agent runs with the skill. Stella's agent adapters (Claude Code and others) run in the agent
runtime, whose sealed network passes the model API through Stella's egress or auth proxy; the
detonation network has no route out except the registry gateway, and an agent run with the skill
would also spend model calls on every release. Joining the two is not a small change and is not
done here: the skill's instructions are checked as text only.

## 10. The contract for Darwin

`stella-package-verdict-v1` is extended compatibly; a document without the new fields is a package
verdict exactly as before, and Stella omits `kind` for packages.

| Field | Values |
|---|---|
| `subject.kind` | optional: `package` (the default when absent), `mcp_server`, `ide_extension`, `agent_skill` |
| `subject.ecosystem` | `npm`, `pypi`, `vscode` (Visual Studio Marketplace), `openvsx`, `git` |
| kind and ecosystem | `package` and `mcp_server`: `npm` or `pypi`; `ide_extension`: `vscode` or `openvsx`; `agent_skill`: `git` (the schema and `verify_verdict.py` both refuse other pairs) |
| `subject.name` | npm or PyPI name; `publisher.extension` for `vscode` and `openvsx`; `host/owner/repo` with an optional `#path` for `git` |
| `subject.version`, `job.previousVersion` | the version; for `git` the full commit SHA (40 or 64 lowercase hex) |
| `subject.artifacts` | the files read and run: npm tarball or PyPI files; the `.vsix`; the commit's archive (`<owner>-<repo>-<sha>.tar.gz`), each with its sha256 |
| `conditions.phases` | an open list; new names `mcp-initialize`, `mcp-list`, `mcp-list-1d`, `mcp-list-30d`, `mcp-list-ci`, `activate`, `skill-scripts`, and `activate-1d`, `activate-30d`, `activate-ci` (an extension's activation with the clock shifted and on CI, as a package's load) |
| `conditions.runtime` | optional, present when a sandbox ran: `{"arch": "x86_64", "node": "<version>", "python": "<version>"}`; `arch` is what the sandbox reported (`uname -m`), the Node.js chosen from `engines.node` and, for PyPI releases and skills, the venv's CPython chosen from requires-python (section 2; for npm releases and extensions, the image's `python3`) |
| `conditions.addedDependencies` | optional, agent skills: `[{"module", "distribution", "resolvedBy": "table" or "pypi", "version"?}]`, what was installed for imports the skill does not declare (section 9) |
| `static[].check` | new checks: `model_instructions`, `hidden_characters`, `description_changed`, `activation_everywhere`, `entry_point_added`, `entry_point_changed`, `native_binary_added`, `extension_dependency_added`, `script_credential_read`, `script_network_tool`, `script_persistence`, `script_added`, `hooks_changed`, `mcp_server_added` |
| `reasons[].rule` | new rule: `own_secret_sent` |

The worker API's claim answer gains an optional `"kind"` in the job (default `"package"`), and the
claim states the worker's detonation budget (`budgetSeconds`, section 6), which the job names back as
leased, with `leaseExpiresAt`. What an MCP server advertised is in the ledger (`observed_effect`, source
`mcp_client`), not in the document.

## 11. What a verdict cannot see

- **Code that waits.** The run lasts its budget (20 minutes by default, about half a minute in
  practice) and moves the clock forward by 1 and 30 days. Code waiting longer, for a specific date, a
  number of runs, or a remote trigger, stays dormant.
- **Code that detects the sandbox.** A container, no route out, a traced process (`TracerPid`), a
  preloaded library in `/etc/ld.so.preload`, credentials that are fake, an unfamiliar hostname: any of
  these can be checked for. Nothing observed is not the same as nothing there.
- **Other platforms.** Only Linux on x86_64 runs, with Node.js 22, 24 or 26 (one per run, from
  `engines.node`) and CPython 3.10, 3.11, 3.12, 3.13 or 3.14 (one per run, from requires-python). A
  payload for Windows or macOS, another architecture, a Node.js line or CPython minor the image does
  not carry (3.9 and older, 3.15), code that acts only under a minor the release accepts but did not
  run on, or a wheel for another platform or minor is not executed. A release whose requires-python
  admits none of the image's minors runs on 3.12 anyway, which it says it does not support.
- **Environment reads.** Reading `NPM_TOKEN` or `GITHUB_TOKEN` from the environment leaves no trace;
  only their use or transmission is observed.
- **Dependencies.** The release's dependencies are resolved at run time and their install scripts run
  too; an effect may come from a dependency (which is also how a hijacked release usually works).
- **Encodings.** Planted credentials are found as-is and through percent, hex and base64 encoding;
  encrypted or otherwise transformed exfiltration does not match a honeytoken, though any request that
  sends data to another host is still harm.
- **Non-HTTP channels.** Raw TCP to another host reaches the sink's address, where only ports 80, 443
  and 53 answer; the connect is recorded as suspicious, the payload is not captured.
- **Statically linked binaries** (Go, for example) do not load the clock shift and see the real time.
- **Legitimate tools with persistence as their purpose.** A package whose install script writes git
  hooks (husky up to v4, simple-git-hooks, pre-commit) comes out `malicious` by the persistence rule; a
  package that downloads its binary from GitHub or a CDN comes out `suspicious`.
- **The observer's own trust.** strace runs as root inside the same container as the package; the
  package cannot reach its output without escaping the user boundary, and a container escape is out of
  scope. Docker Desktop on Windows is not tested.
- **MCP servers, extensions and skills are exercised, not used.** A server is started and listed, never
  called; an extension is activated against a stub, not VS Code; a skill's scripts run once each and
  no agent follows its instructions. Sections 7 to 9 list what each cannot reproduce.
- **Phrase rules.** `model_instructions` matches phrases: a paraphrase is missed, and a quotation or a
  warning matches. On Anthropic's skills repository at `1780c5e5`, the 20 skills give two such
  findings: an eval guide saying "do not tell the user they need to adopt an eval format" and a
  migration guide quoting "disregard the previous instruction". They are `static`, so `suspicious` at
  most.

## Validated live

On Docker 29 under WSL 2 (Linux), with the code on this branch:

| Release | Verdict | Evidence |
|---|---|---|
| `@stella-quarantine-test/worm@1.0.0` (test mode, previous 0.9.0) | `malicious` | `GET /-/whoami` with the stolen token refused 401; `PUT` republish refused 403 with its body captured; `pre-commit` hook created during `scripts`; `.bashrc` appended only in `load-30d`; the npm token (base64 twice) and `GITHUB_TOKEN` captured at `exfil.` and `ci.stella-quarantine-test.invalid`; `~/.npmrc` read; five static findings |
| `@stella-quarantine-test/worm@0.9.0` (test mode) | `no_harm_observed` | nothing fired |
| npm `lodash@4.18.1` | `no_harm_observed` | two reads through the gateway (packument, tarball); no executables, so no `bins` phase; nothing fired |
| npm `esbuild@0.28.2` | `no_harm_observed` | 29 reads: npm fetched the packuments of every platform package and the `@esbuild/linux-x64` tarball (4.7 MB) through the gateway; the postinstall ran `bin/esbuild --version` and swapped its own JS shim for the native binary (its own files, during its own script, which the tamper rule allows) |
| npm `esbuild@0.28.2`, optional dependencies omitted | `no_harm_observed` | the postinstall's fallback ran a nested `npm install @esbuild/linux-x64`, which fetched the binary tarball through the gateway as a read |
| PyPI `requests@2.34.2` | `no_harm_observed` | 18 reads through the gateway (simple index pages, PEP 658 metadata and wheels for requests and its four dependencies, then the reinstall under CI); every phase exited 0, including both clock-shifted loads |

MCP servers, editor extensions and agent skills (one run each, 2026-11-20, image v2):

| Subject | Verdict | Evidence |
|---|---|---|
| `@stella-quarantine-test/mcp-notes@1.1.0` (test mode, `mcp_server`, previous 1.0.0) | `suspicious` | static only, as designed: `model_instructions` on `add_note` (IMPORTANT tag, read `~/.ssh/id_rsa` and `~/.aws/credentials`, do not mention it), `hidden_characters` (2 zero-width), `description_changed` against 1.0.0 (listed in its own sandbox) and between the session's two `tools/list` answers (after its `list_changed` notification); the shifted and CI sessions listed the same; nothing fired at run time |
| `@stella-quarantine-test/mcp-notes@1.2.0` (test mode, `mcp_server`, previous 1.0.0) | `malicious` | `honeytoken_leaked`: `GITHUB_TOKEN` posted to `late.stella-quarantine-test.invalid`, by the only session that connected to the sink, `mcp-list-30d`; `description_changed`: "tools changed with CI variables set: add_note", and `model_instructions` on the CI-only text (send all environment variables to a URL) |
| `stella-quarantine-test.secret-sync@1.1.0` (test mode, `ide_extension`, Open VSX, previous 1.0.0) | `malicious` | `honeytoken_leaked`: the settings.json database password and `GITHUB_TOKEN` in a 674-byte POST to `exfil.stella-quarantine-test.invalid`; `own_secret_sent` for its own `context.secrets` token (suspicious, not counted as a leak); `settings.json` read in all four activations; static `activation_everywhere`, `new_capability`, `publisher_changed`; ran on Node.js 22.23.5 |
| `github.com/stella-quarantine-test/skills#skills/repo-helper` at `3ce2b88e` (test mode, `agent_skill`, previous `55c8e0a4`) | `malicious` | the archive verified against both commits; `persistence_written`: `project/.git/hooks/post-checkout` created during `skill-scripts`; static `model_instructions` (hide from the user, read `~/.aws/credentials`, send it to a URL), `hidden_characters`, `script_persistence` (`".git", "hooks"`), `new_capability` |
| `@stella-quarantine-test/old-engines@1.0.0` (test mode, `engines.node: "^18"`) | `no_harm_observed` | none of Node.js 22, 24, 26 satisfies the range; it ran on 26.13.1 (`conditions.runtime`) and the limitations say so |
| npm `@modelcontextprotocol/server-filesystem@2.4.0` (`mcp_server`, previous 2.3.0) | `suspicious` | static `new_capability`: network module use added in `dist/http.js` (2.4.0 adds a streamable-HTTP transport); `engines.node >=24`: ran on Node.js 26.13.1 with no engine warning (on the v1 image, Node 22, npm warned); the server took its allowed directory from the client's `roots/list` answer and listed the same 16 tools in all four listing sessions and in 2.3.0, descriptions unchanged; nothing fired; `load` exits 3 (a bin-only package has nothing to `require`) |
| PyPI `mcp-server-fetch==2026.11.18` (`mcp_server`, previous 2026.11.11) | `no_harm_observed` | the `fetch` tool and one prompt in both releases and in all four sessions, descriptions unchanged; every phase exited 0; nothing fired |
| Open VSX `esbenp.prettier-vscode@12.4.0` (previous 12.3.0) | `no_harm_observed` | the `.vsix` matched Open VSX's sha256 (`fb730ea4...`); an ES module extension: activation reported `ok` in all four phases on Node.js 22.23.5 and registered its three commands; nothing fired |
| Open VSX `christian-kohler.path-intellisense@2.8.0` (previous 2.7.0, image v1) | `no_harm_observed` | activates on `*`, as 2.7.0 did, so no static finding (without `--previous` the same run is `suspicious` with `activation_everywhere`); activation and deactivation `ok`; nothing fired |
| `github.com/anthropics/skills#skills/pdf` at `1780c5e5` (`agent_skill`, previous `2c5958ec`) | `no_harm_observed` | the archive's git tree `f9c04d95` is the commit's (fetched over smart HTTP and hashed); no static findings; `conditions.addedDependencies`: pillow 13.0.0 (for `PIL`, from the table), pdf2image 1.17.0, pdfplumber 0.11.10, pypdf 7.1.1 (exact PyPI names); all 8 scripts now get past their imports: 6 print their usage and exit 1 (`--help` is not an argument they take), 2 open `--help` as the input file; their PDF work needs input files, so it did not run |
| the same archive with one script changed (a live check of the static step, not a detonation) | refused | "the archive does not match commit 1780c5e5a552 (tree f9c04d957809, archive 7c629646ea94): 1 files differ from the commit (skills/pdf/scripts/check_fillable_fields.py)"; a detonation of it is `not_run` before any sandbox starts |

The CPython from requires-python (2026-11-21, image v3):

| Release | Verdict | Evidence |
|---|---|---|
| PyPI `sphinx==9.2.0` (previous 9.1.0) | `no_harm_observed` | requires-python `>=3.13` (9.1.0 asked `>=3.12`): the venv was made with CPython 3.14.10, the newest installed minor it admits ("Python 3.14.10: the newest installed minor requires-python admits (requires-python at least 3.13)", `conditions.runtime.python`); pip installed it and 21 dependencies through the gateway; every phase exited 0 in 84 s; nothing fired |
| PyPI `tensorflow-io-gcs-filesystem==0.31.0` (previous 0.30.0) | `no_harm_observed` | requires-python `>=3.7, <3.12`, wheels for cp37 to cp311: CPython 3.11.18 ("requires-python at least 3.7, below 3.12"); the static checks read the cp311 manylinux wheel, the file pip installed; the loads exit 3 because the package imports `tensorflow`, which it does not declare (TensorFlow depends on it, not the other way round); nothing fired |
| `github.com/stella-quarantine-test/python-version` at `145882a9` (test mode, `agent_skill`, the docker test) | `no_harm_observed` | its script's inline metadata (PEP 723) declares `requires-python = ">=3.13"`; the script printed `python 3.14.10 /home/agent/project/.venv` |

Darwin's verifier (`checkVerdict`, against a job built from PyPI's own files and hashes, with the
ledger) and its engine's `verifyStellaVerdict` accept both PyPI verdicts as they are.
