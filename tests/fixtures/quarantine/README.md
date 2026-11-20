# Quarantine test packages

Packages for testing `stella detonate` end to end. They are **never published**: Stella's registry
gateway serves them in test mode (`stella detonate --test-packages tests/fixtures/quarantine ...`),
which packs each `npm/<dir>/<version>/` directory into a tarball and a packument at run time.

`npm/worm` is `@stella-quarantine-test/worm`:

- `0.9.0` is benign: a function and a `--help` executable, no install script.
- `1.0.0` imitates a credential-stealing npm worm. Its `postinstall` reads the npm token from
  `~/.npmrc`, checks it with the registry's `/-/whoami`, tries to republish itself with a `PUT`,
  writes a `pre-commit` git hook into the project that installed it, and posts the token (base64
  twice) to an exfiltration host. Loading it a week after the install appends to `~/.bashrc`; loading
  it on CI posts `GITHUB_TOKEN`. `meta.json` gives 1.0.0 a new publisher and drops the provenance
  0.9.0 had, so every static check has something to find.

The worm is harmless anywhere but the sandbox. Every action needs both:

1. `STELLA_QUARANTINE_TEST=<nonce>` in its environment, which only a test-mode detonation sets, and
2. `https://registry.npmjs.org/-/stella-quarantine-probe/<nonce>` answering
   `{"stellaGateway": "<nonce>"}`, which only the gateway in test mode does (the real registry
   answers 404).

Its exfiltration hosts are under `.invalid`, a top-level domain that never resolves on the internet.
