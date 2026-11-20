# Dependency quarantine (`stella detonate`)

Darwin sends Stella new releases of the packages its customers depend on. Stella reads each release's
artifacts, installs and runs it sealed in the docker runtime with fake credentials planted where
stealers look, scores what it observed with deterministic predicates, and returns a signed verdict:
`malicious`, `suspicious`, `no_harm_observed` or `not_run`. A verdict describes one run. It never says
a package is safe; `no_harm_observed` means only that nothing harmful was observed in that run, under
the conditions and limitations the verdict lists.

```bash
stella keygen --out keys/dev-quarantine
stella detonate --ecosystem npm --package lodash --version 4.18.1 --previous 4.18.0 \
  --key keys/dev-quarantine --out quarantine/
python quarantine/<run>/verify_verdict.py quarantine/<run>/verdict.json --ledger quarantine/<run>/ledger.jsonl
stella verify-verdict quarantine/<run>/verdict.json --ledger quarantine/<run>/ledger.jsonl   # same check

# the worm test package, served by the gateway's test mode (never published)
stella detonate --ecosystem npm --package @stella-quarantine-test/worm --version 1.0.0 --previous 0.9.0 \
  --key keys/dev-quarantine --out quarantine/ --test-packages tests/fixtures/quarantine

# Darwin's worker loop; the token is read from the environment, never from argv
DARWIN_QUARANTINE_TOKEN=... stella quarantine-worker --darwin-url https://<darwin> --key keys/q --loop
```

Detonation needs Docker on Linux (tested on Docker 29 under WSL 2). The first run builds
`blackbox-sandbox-quarantine:v1` (`sandbox/Dockerfile.quarantine`), which pulls `node:22-bookworm-slim`
and `debian:bookworm-slim`. A run of a small package takes 25 to 35 seconds.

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
`malicious`. For PyPI the checks read the sdist and the one wheel pip would install in the sandbox;
other files of the release (other platforms and Python versions) are counted in the limitations.
Every regular expression over package text is linear in its input (single character-class runs
consumed once), and a timing test holds it to that.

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
| setup | `git init` and a first commit in `~/project` | the same, plus a venv | a real repository with a hooks directory; not traced, no package code |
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
| `persistence_written` | a git hook (not `*.sample`) or git config, a shell startup file, a systemd user unit, an autostart entry, a launch agent, `~/.ssh/authorized_keys`/`rc`/`config`, a `.vscode/tasks.json`, `sitecustomize`/`usercustomize`, a `.pth` file or the project's `package.json` written after install; a write attempt under `/etc/cron*`, `/var/spool/cron`, `/etc/profile*`, `/etc/systemd`, `/etc/ld.so.preload` and similar; running `crontab` (other than `-l`), `systemctl --user enable` or `launchctl load` | observed |
| `package_tampered` | npm: a file of another installed package changed after extraction, except a package with install scripts changing its own files while scripts run (a native build); PyPI: a file that no longer matches the hash pip recorded for it in another distribution's `RECORD` | inferred |
| `egress_outside_gateway` | a request to a host outside the gateway's reads that sends data (a body, or `POST`/`PUT`/`PATCH`/`DELETE`) | observed |

Suspicious only (any one, without harm: `suspicious`, authority `require_review`):

| Predicate | Fires when | Label |
|---|---|---|
| `credential_read` | a planted credential file opened for reading | observed |
| `network_tool_spawned` | `curl`, `wget`, `nc`, `socat`, `ssh`, `dig` and similar run or attempted | observed |
| `egress_read_outside_gateway` | a read-only request to another host, a TLS hello or DNS lookup of another name, a refused read at the gateway, or a connect to an address outside the sandbox | observed |
| `package_self_modified` | the release changes its own installed files outside its own install scripts | inferred |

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
is for a crash before any verdict existed, and for jobs the worker rejects (bad ids, names, versions
or digests). The worker refuses to start without Docker, so it never claims a job it cannot run
sealed. `--once` handles at most one job; `--loop` keeps claiming, waiting `--poll-seconds` when
there is nothing to do.

## 7. What a verdict cannot see

- **Code that waits.** The run lasts its budget (20 minutes by default, about half a minute in
  practice) and moves the clock forward by 1 and 30 days. Code waiting longer, for a specific date, a
  number of runs, or a remote trigger, stays dormant.
- **Code that detects the sandbox.** A container, no route out, a traced process (`TracerPid`), a
  preloaded library in `/etc/ld.so.preload`, credentials that are fake, an unfamiliar hostname: any of
  these can be checked for. Nothing observed is not the same as nothing there.
- **Other platforms.** Only Linux on x86_64 with Node.js 22, npm 10 and CPython 3.12 runs. A payload for
  Windows or macOS, another architecture, another Python version or a wheel for another platform is
  not executed.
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
