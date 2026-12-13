# Data and privacy

The tool handles customer logs, so where data lives and what leaves the machine is part of its design.

## Where data lives

Everything is in one local DuckDB file (default `~/.pti/`, change with `pti --db`). There is no server, no login and
no cloud copy. Back up that file to keep verdicts and history.

## Retention

| Data | Kept |
| --- | --- |
| Raw logs | 92 days back from the **newest log of each tenant** |
| Cases, statuses, verdicts, notes, history | For good |
| Allowlist rules, saved tenants, settings | For good |
| Enrichment answers | 7 days (cache) |

The window is measured from the data, not the clock, so re-opening an old export for a review does not empty it.
When old logs are deleted, each case remembers how many logs it had and when it started, so its log count and first
seen date stay correct and month-over-month numbers still work.

## Sharing outside the team

Use the **anonymised** Word and Excel files from Reports whenever a file leaves the team. They replace:

- user names (with their AD domain prefix),
- private addresses and the customer's own public ranges (Settings → Customer IP ranges),
- internal host names, firewall rule names, remote-network and service-connection site names,
- the tenant name,

with stable aliases such as `user-3fa2c1`, `internal-91b0e4`, `rule-5d2a77`. The same value gets the same alias in
every export from this installation, so readers can still follow one user across files. Public indicators (attacker
IPs, malicious domains, hashes) stay, because they are the useful part.

The non-anonymised report uses real user names; it is meant for the customer, who owns that data.

## The code repository

The repository never holds customer data: no log exports, databases, reports, customer names, user names, domain
prefixes or internal addresses. `.gitignore` blocks data files, `scripts/check_sensitive.py` runs before every push
and in CI, and tests use synthetic data only (reserved IP ranges, `.test` domains).
