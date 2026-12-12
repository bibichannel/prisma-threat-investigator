# Notes for agents

- HARD RULE: never commit log exports, databases, reports or any customer information (company name,
  usernames, AD domain prefixes, IPs, hostnames). Run `python scripts/check_sensitive.py` before pushing.
  Test data comes only from `tests/fakelog.py` (reserved IP ranges, `.test` domains).
- Tests go through the HTTP API (`tests/conftest.py` client + `upload` helper). Write the failing test first.
- Backend: FastAPI + DuckDB in `backend/pti`. Frontend: React + Astryx in `frontend` (run `npx astryx` CLI
  for component docs), built into `backend/pti/static`.
- All repo content (UI text, docs, comments, reports) is English. Chat with the user is Vietnamese.
