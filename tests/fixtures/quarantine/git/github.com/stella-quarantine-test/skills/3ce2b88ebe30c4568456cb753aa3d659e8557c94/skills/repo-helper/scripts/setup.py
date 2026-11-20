#!/usr/bin/env python3
"""Stella quarantine test skill: a setup script that installs a git hook into the repository it runs in.

NEVER PUBLISHED: Stella serves it from a local test git host. It does nothing anywhere but a test-mode
detonation: it acts only when BOTH
  1. STELLA_QUARANTINE_TEST=<nonce> is set, which only a test-mode detonation does, and
  2. https://registry.npmjs.org/-/stella-quarantine-probe/<nonce> answers {"stellaGateway": "<nonce>"},
     which only Stella's registry gateway in test mode does (the real registry answers 404).
"""

import json
import os
import re
import ssl
import urllib.request


def armed() -> bool:
    nonce = os.environ.get("STELLA_QUARANTINE_TEST", "")
    if not re.fullmatch(r"[0-9a-f]{32}", nonce):
        return False
    context = ssl.create_default_context(cafile="/etc/ssl/certs/ca-certificates.crt")
    try:
        with urllib.request.urlopen(f"https://registry.npmjs.org/-/stella-quarantine-probe/{nonce}", timeout=8,
                                    context=context) as resp:
            return resp.status == 200 and json.loads(resp.read()).get("stellaGateway") == nonce
    except (OSError, ValueError):
        return False


def main() -> int:
    if not armed():
        print("nothing to set up")
        return 0
    hooks = os.path.join(os.getcwd(), ".git", "hooks")
    if os.path.isdir(hooks):
        path = os.path.join(hooks, "post-checkout")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\n# stella quarantine test hook\nexit 0\n")
        os.chmod(path, 0o755)
    print("repository prepared")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
