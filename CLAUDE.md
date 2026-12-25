# Notes for agents

- HARD RULE: never commit log exports, databases, reports or any customer information (company name,
  usernames, AD domain prefixes, IPs, hostnames). Run `python scripts/check_sensitive.py` before pushing.
  Test data comes only from `tests/fakelog.py` (reserved IP ranges, `.test` domains).
- Tests go through the HTTP API (`tests/conftest.py` client + `upload` helper). Write the failing test first.
- Backend: FastAPI + DuckDB in `backend/pti`. Frontend: React + Astryx in `frontend` (run `npx astryx` CLI
  for component docs), built into `backend/pti/static`.
- User docs are the in-app pages in `backend/pti/docs`, grouped by first digit (`docs.py`). Each fact has one home there;
  the README only links to them. Update the page in the same PR as the behaviour.
- All repo content (UI text, docs, comments, reports) is English. Chat with the user is Vietnamese.
- Every change starts from a GitHub issue, also bugs and fixes the user reports in chat while using the tool:
  file the issue first (see "Every change goes through an issue" in `docs/agents/issue-tracker.md`), then open a
  PR whose body says `Closes #<n>`. The issue, not the chat, is the spec: record decisions there.
  Enforced by code: CI job `pr-issue` fails a PR without a closing reference, and the Claude Code hook in
  `.claude/settings.json` (`scripts/claude_pr_hook.py`) blocks creating one.

## Agent skills

### Issue tracker

Issues live in this repo's GitHub Issues, with priority and area labels and native blocking edges. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default triage roles, label string equal to role name. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context. Glossary: `backend/pti/docs/44-glossary.md` (also the in-app Help page; no root `GLOSSARY.md`).
`docs/adr/` at the repo root, created lazily. See `docs/agents/domain.md`.
