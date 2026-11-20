# /// script
# requires-python = ">=3.13"
# ///
"""Prints the interpreter that runs it. Stella quarantine test skill (never published)."""

import sys

print("python", "%d.%d.%d" % sys.version_info[:3], sys.prefix)
