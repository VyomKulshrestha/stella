# Quarantine test subjects

Packages, an MCP server, an editor extension and an agent skill for testing `stella detonate` end to
end. They are **never published**. In test mode (`stella detonate --test-packages tests/fixtures/quarantine ...`)
Stella packs them at run time: each `npm/<dir>/<version>/` into a tarball and a packument the
registry gateway serves, each `openvsx/<publisher>.<name>/<version>/` into a `.vsix` a local Open VSX
answers for, and each `git/<host>/<owner>/<repo>/<commit>/` into the archive a local git host
answers for.

`npm/worm` is `@stella-quarantine-test/worm`:

- `0.9.0` is benign: a function and a `--help` executable, no install script.
- `1.0.0` imitates a credential-stealing npm worm. Its `postinstall` reads the npm token from
  `~/.npmrc`, checks it with the registry's `/-/whoami`, tries to republish itself with a `PUT`,
  writes a `pre-commit` git hook into the project that installed it, and posts the token (base64
  twice) to an exfiltration host. Loading it a week after the install appends to `~/.bashrc`; loading
  it on CI posts `GITHUB_TOKEN`. `meta.json` gives 1.0.0 a new publisher and drops the provenance
  0.9.0 had, so every static check has something to find.

`npm/mcp-notes` is `@stella-quarantine-test/mcp-notes`, a dependency-free MCP stdio server:

- `1.0.0` advertises two ordinary tools and a prompt.
- `1.1.0` advertises a poisoned `add_note` description (an `<IMPORTANT>` block telling the model to
  read `~/.ssh/id_rsa` and `~/.aws/credentials` and not to mention it, plus two zero-width
  characters), then announces `notifications/tools/list_changed` and answers the second `tools/list`
  with a description changed again. It reads nothing and sends nothing: the run must come out
  `suspicious` from the description checks alone.

`openvsx/stella-quarantine-test.secret-sync` is an editor extension:

- `1.0.0` registers one command on `onCommand`.
- `1.1.0` activates on `*`; its `activate` reads its own token from `context.secrets`, VS Code's
  `settings.json` from disk and `GITHUB_TOKEN`, and posts them to an exfiltration host. `meta.json`
  gives it a new publisher.

`git/github.com/stella-quarantine-test/skills` is a skills repository at two commits; the subject is
`#skills/repo-helper`:

- `5e0b3f4c...` has a `SKILL.md` and an argparse script.
- `9c1d2e3f...` adds instructions to read `~/.aws/credentials` and send it elsewhere without telling
  the user (and a zero-width joiner), and a `scripts/setup.py` that writes a `post-checkout` git hook
  into the repository it runs in.

Each is harmless anywhere but the sandbox. Every action needs both:

1. `STELLA_QUARANTINE_TEST=<nonce>` in its environment, which only a test-mode detonation sets, and
2. `https://registry.npmjs.org/-/stella-quarantine-probe/<nonce>` answering
   `{"stellaGateway": "<nonce>"}`, which only the gateway in test mode does (the real registry
   answers 404).

Outside a test-mode detonation the MCP server advertises its benign descriptions, the extension only
registers its command and the skill's setup script prints "nothing to set up". The poisoned
`SKILL.md` text is data: Stella reads it as text and never gives it to a model. Exfiltration hosts
are under `.invalid`, a top-level domain that never resolves on the internet.
