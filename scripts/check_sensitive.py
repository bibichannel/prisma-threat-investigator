#!/usr/bin/env python3
"""Refuse to commit/push customer data.

Checks every file tracked or staged by git:
  * blocked file types (log exports, databases) and files over 1 MB;
  * regexes listed in `.sensitive-patterns` (one per line, kept OUT of git, e.g. the
    customer's name, AD domain prefixes, public IP ranges). Each engineer keeps their own.
Exit code 1 when something is found. Used by the pre-push hook and CI.
"""
import re
import subprocess
import sys
from pathlib import Path

BLOCKED_SUFFIXES = {".csv", ".xlsx", ".xls", ".duckdb", ".wal", ".parquet", ".pkl", ".pcap", ".log"}
MAX_BYTES = 1_000_000
ROOT = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())


def files() -> list[Path]:
    out = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=ROOT, text=True)
    return [ROOT / f for f in out.splitlines() if f]


def patterns() -> list[re.Pattern]:
    p = ROOT / ".sensitive-patterns"
    if not p.exists():
        return []
    lines = [ln.strip() for ln in p.read_text(encoding="utf-8").splitlines()]
    return [re.compile(ln, re.IGNORECASE) for ln in lines if ln and not ln.startswith("#")]


def main() -> int:
    pats, problems = patterns(), []
    for f in files():
        rel = f.relative_to(ROOT)
        if not f.is_file():
            continue
        if f.suffix.lower() in BLOCKED_SUFFIXES:
            problems.append(f"{rel}: blocked file type")
            continue
        if f.stat().st_size > MAX_BYTES:
            problems.append(f"{rel}: larger than 1 MB")
            continue
        try:
            text = f.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for pat in pats:
            for n, line in enumerate(text.splitlines(), 1):
                if pat.search(line):
                    problems.append(f"{rel}:{n}: matches a pattern from .sensitive-patterns")
                    break
    if not pats:
        print("note: no .sensitive-patterns file; only file types and sizes were checked", file=sys.stderr)
    for p in problems:
        print("SENSITIVE:", p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
