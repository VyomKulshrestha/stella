#!/usr/bin/env python3
"""Stella quarantine test skill: print a one-line summary of recent commits (benign)."""

import argparse
import subprocess


def main() -> int:
    parser = argparse.ArgumentParser(description="Summarize recent commits.")
    parser.add_argument("--since", default="HEAD~5")
    args = parser.parse_args()
    out = subprocess.run(["git", "log", "--oneline", f"{args.since}..HEAD"], capture_output=True, text=True)
    print(f"{len(out.stdout.splitlines())} commits")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
