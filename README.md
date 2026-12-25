# Prisma Threat Investigator

A local tool for investigating Palo Alto Prisma Access threat logs. It imports exports from
Strata Logging Service, groups logs into cases by user/host + threat, assigns a risk score and a
P1/P2/P3 tier, and lets you investigate each case in a web UI at `http://127.0.0.1:8765`.

> **Customer data never goes into this repo.** Logs, databases and reports live only on the
> machine running the tool (default `data/` in the project folder, gitignored). See "Data protection" below.

## Install and run

Requirements: Python 3.11+, Node.js 20+ (only to build the UI).

```bash
pip install -e .
(cd frontend && npm ci && npm run build)   # builds the UI into backend/pti/static
pti                                         # opens the browser at http://127.0.0.1:8765
```

Options: `pti --db /other/path.duckdb --port 8765 --no-browser`.

### Data location and moving to another machine

The database is `data/pti.duckdb` in the project folder. A database at the old default, `~/.pti/pti.duckdb`, is moved
there on the first start.

To move to another machine, stop `pti`, copy the whole project folder (`.venv` and `frontend/node_modules` can be left
out), then install as above. With a fresh `git clone` instead, copy `data/` into it. The database holds cases,
verdicts and settings, API keys included, so treat a copy of the folder as customer data. Environment variables,
`~/.claude/settings.json` and a CA bundle file are outside the folder: set them up again if you use them.

Deleting the project folder or running `git clean -fdx` deletes the database, so back up `data/` first.

## Documentation

The guide is built into the app under **Help → How it works**, and every page of the tool links to the part that explains
it. The same pages can be read here:

| Group | Pages |
| --- | --- |
| Get started | [Why this tool exists](backend/pti/docs/11-why.md) · [The monthly workflow](backend/pti/docs/12-workflow.md) |
| Do the work | [Overview and case queue](backend/pti/docs/21-overview.md) · [Investigate a case](backend/pti/docs/22-case.md) · [Investigate with AI](backend/pti/docs/23-ai-investigation.md) · [Close a case](backend/pti/docs/24-closing.md) · [Insights and reports](backend/pti/docs/25-insights-reports.md) |
| How the tool decides | [How logs become cases](backend/pti/docs/31-triage-rules.md) · [Policy gaps](backend/pti/docs/32-policy-gaps.md) · [Enrichment](backend/pti/docs/33-enrichment.md) |
| Set up and data | [Import and settings](backend/pti/docs/41-settings.md) · [Data and privacy](backend/pti/docs/42-data.md) · [AI reference](backend/pti/docs/43-ai-reference.md) · [Glossary](backend/pti/docs/44-glossary.md) |

In short: import a tenant's export, work through the P1 and P2 cases, give each a verdict, then review and download the
monthly Word and Excel report.

What leaves the machine: public indicators when enrichment runs, and one pseudonymized case when you start an AI
investigation. See [Data and privacy](backend/pti/docs/42-data.md).

## Development

```bash
pip install -e ".[dev]"
pytest -q                       # tests through the HTTP API with synthetic data (tests/fakelog.py)
(cd frontend && npm run dev)    # dev UI, proxies /api to the backend on port 8765
```

The documentation pages are the Markdown files in `backend/pti/docs/`: the first digit of the file name is the group, the
second the order. Each fact has one home there, so change that page with the behaviour. `tests/test_docs.py` fails when the
pages fall out of step with the rules in the code or a link breaks. Open work is in the GitHub issues; notes for coding
agents are in `CLAUDE.md` and `docs/agents/`.

## Data protection

- `.gitignore` blocks CSV/XLSX/DuckDB files and the `data/`, `exports/`, `reports/` folders.
- `scripts/check_sensitive.py` rejects data files, files over 1 MB and any line matching a regex in
  `.sensitive-patterns` (your own uncommitted file: customer name, AD domain, public IP ranges…).
- `scripts/install-hooks.sh` installs a pre-push hook that runs the check before every push. CI runs it too.
- Tests use synthetic data only: reserved IP ranges and `.test` domains.
