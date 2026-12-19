"""Repo tooling: the "PR says Closes #n" gate (CI checker + Claude Code hook). See #42."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "scripts" / "check_pr_issue.py"
HOOK = ROOT / "scripts" / "claude_pr_hook.py"


def run_checker(body: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(CHECKER)], env={"PR_BODY": body}, capture_output=True, text=True)


def run_hook(payload: dict) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(HOOK)], input=json.dumps(payload), capture_output=True, text=True)


def bash(command: str) -> dict:
    return {"tool_name": "Bash", "tool_input": {"command": command}}


@pytest.mark.parametrize("body", ["Closes #12", "fixes #3", "Some text\n\nResolved #40 and closes #41", "CLOSE #7"])
def test_checker_accepts_closing_reference(body):
    assert run_checker(body).returncode == 0


@pytest.mark.parametrize("body", ["", "Refs #12", "See issue 12", "closes 12", "Closes #"])
def test_checker_rejects_missing_reference(body):
    result = run_checker(body)
    assert result.returncode == 1
    assert "Closes #" in result.stderr


def test_hook_blocks_gh_pr_create_without_reference():
    result = run_hook(bash('gh pr create --title "x" --body "just a change"'))
    assert result.returncode == 2
    assert "issue" in result.stderr


def test_hook_allows_gh_pr_create_with_reference():
    assert run_hook(bash('gh pr create --title "x" --body "Closes #42"')).returncode == 0


def test_hook_reads_body_file(tmp_path):
    body = tmp_path / "body.md"
    body.write_text("Summary\n\nCloses #42\n")
    assert run_hook(bash(f"gh api repos/o/r/pulls -X POST -f title=x -F body=@{body}")).returncode == 0
    body.write_text("Summary only\n")
    assert run_hook(bash(f"gh pr create --title x --body-file {body}")).returncode == 2


def test_hook_blocks_gh_api_pull_create_without_reference():
    assert run_hook(bash("gh api repos/o/r/pulls -X POST -f title=x -f body=change -f head=a -f base=main")).returncode == 2


def test_hook_blocks_mcp_create_pull_request_without_reference():
    payload = {"tool_name": "mcp__github__create_pull_request", "tool_input": {"title": "x", "body": "no ref"}}
    assert run_hook(payload).returncode == 2
    payload["tool_input"]["body"] = "Closes #42"
    assert run_hook(payload).returncode == 0


@pytest.mark.parametrize("command", [
    "pytest -q",
    "gh api repos/o/r/pulls/41",
    "gh api repos/o/r/pulls/41/comments -X POST -f body=hi",
    "gh api repos/o/r/issues -X POST -f title=x -f body=y",
])
def test_hook_ignores_other_commands(command):
    assert run_hook(bash(command)).returncode == 0


def test_hook_is_registered_in_project_settings():
    settings = json.loads((ROOT / ".claude" / "settings.json").read_text())
    commands = [h["command"] for entry in settings["hooks"]["PreToolUse"] for h in entry["hooks"]]
    assert any("claude_pr_hook.py" in c for c in commands)


def test_ci_workflow_runs_checker_on_pull_requests():
    text = (ROOT / ".github" / "workflows" / "pr-issue.yml").read_text()
    assert "pull_request" in text and "check_pr_issue.py" in text
    assert "PR_BODY: ${{ github.event.pull_request.body }}" in text
