#!/usr/bin/env python3
"""Claude Code PreToolUse hook: block creating a PR whose body does not close an issue.

Registered in .claude/settings.json. Reads the hook payload (JSON) on stdin. Exit 2 blocks the tool
call and shows stderr to the agent; exit 0 lets it through. CI (pr-issue.yml) is the hard gate; this
hook only stops an agent earlier, before it waits for a red check.
"""
import json
import re
import shlex
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_pr_issue import MESSAGE, has_closing_reference  # noqa: E402

# `gh api repos/<o>/<r>/pulls` with a title field = create a PR (sub-paths like /pulls/41 are not creates).
GH_API_PULL_CREATE = re.compile(r"\bgh\s+api\b.*\brepos/[^\s/]+/[^\s/]+/pulls(?=[\s'\"]|$)", re.DOTALL)
TITLE_FIELD = re.compile(r"\btitle=")


def is_pr_create(command: str) -> bool:
    if re.search(r"\bgh\s+pr\s+create\b", command):
        return True
    return bool(GH_API_PULL_CREATE.search(command) and TITLE_FIELD.search(command))


def body_files(command: str) -> list[Path]:
    """Files the command reads the body from: --body-file X, -F body=@X, --field body=@X."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    found = []
    for i, tok in enumerate(tokens):
        if tok in ("--body-file", "-F", "--field") and i + 1 < len(tokens):
            nxt = tokens[i + 1]
            if tok == "--body-file":
                found.append(Path(nxt))
            elif nxt.startswith("body=@"):
                found.append(Path(nxt[len("body=@"):]))
        elif tok.startswith("--body-file="):
            found.append(Path(tok.split("=", 1)[1]))
    return found


def command_text(command: str) -> str:
    parts = [command]
    for f in body_files(command):
        try:
            parts.append(f.expanduser().read_text(encoding="utf-8"))
        except OSError:
            pass
    return "\n".join(parts)


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        return 0
    tool = payload.get("tool_name", "")
    args = payload.get("tool_input") or {}
    if tool == "Bash":
        command = str(args.get("command", ""))
        if not is_pr_create(command) or has_closing_reference(command_text(command)):
            return 0
    elif tool.endswith("create_pull_request"):
        if has_closing_reference(str(args.get("body", ""))):
            return 0
    else:
        return 0
    print(MESSAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
