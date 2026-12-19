#!/usr/bin/env python3
"""Fail when a pull request body does not close an issue.

Repo rule (see docs/agents/issue-tracker.md): every change starts from a GitHub issue and the PR body
says `Closes #<n>`. CI passes the body in the PR_BODY environment variable; the Claude Code hook
(scripts/claude_pr_hook.py) imports `has_closing_reference`.
"""
import os
import re
import sys

# GitHub's closing keywords: close(s/d), fix(es/ed), resolve(s/d), followed by an issue reference.
CLOSING = re.compile(r"\b(close[sd]?|fix(e[sd])?|resolve[sd]?)\s*:?\s+#\d+\b", re.IGNORECASE)

MESSAGE = (
    "PR body has no issue reference. Every change starts from a GitHub issue "
    "(docs/agents/issue-tracker.md): file the issue first, then put `Closes #<n>` in the PR body."
)


def has_closing_reference(body: str) -> bool:
    return bool(CLOSING.search(body or ""))


def main() -> int:
    if has_closing_reference(os.environ.get("PR_BODY", "")):
        return 0
    print(MESSAGE, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
