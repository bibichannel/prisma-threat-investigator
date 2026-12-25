# Data and privacy

The tool handles customer logs, so where data lives and what leaves the machine is part of its design.

## Where data lives

Everything is in one local DuckDB file: `data/pti.duckdb` in the project folder (change with `pti --db`). There is no
server, no login and no cloud copy. Git ignores the file, so it is never pushed.

- **Moving to another machine:** stop `pti`, copy the project folder with `data/` in it, and install again there.
- **Sharing the folder:** the file holds customer logs and your API keys. Leave `data/` out of any copy you give away.
- **Backup:** copy `data/` while `pti` is stopped. Deleting the project folder or running `git clean -fdx` deletes the
  database too.

Two features send data out, both only when you use them: enrichment sends public indicators to threat-intel
sources ([What enrichment sends](#docs/data/what-enrichment-sends)), and an AI investigation sends the pseudonymized case to the configured AI
gateway ([What an AI investigation sends](#docs/data/what-an-ai-investigation-sends)).

## Retention

| Data | Kept |
| --- | --- |
| Raw logs | 92 days (3 months) back from the **newest log of each tenant**, or 6, 12 or 24 months or everything, set per tenant in [Settings](#docs/settings/settings) → Raw log retention |
| Cases, statuses, verdicts, notes, history | For good |
| Allowlist rules, saved tenants, settings | For good |
| Enrichment answers | 7 days (cache) |

The window is measured from the data, not the clock, so re-opening an old export for a review does not empty it.
When old logs are deleted, each case remembers how many logs it had and when it started, so its log count and first
seen date stay correct.

A shorter period deletes the older logs as soon as you save it. A longer one only keeps logs from then on: deleted logs
do not come back, and importing their file again skips them, because the case has already counted them. So choose a
longer period **before** the import that would push old logs out.

What is worked out from the raw logs covers only the months still kept: the evidence of a case, the logs in
[Search](#docs/case/search), the month comparison on Insights, policy gaps and reports. Create and download a month's report before its logs are deleted.

## What enrichment sends

Only **public** indicators leave the machine: public IPs, external domains, URLs and file hashes. These are never
sent:

- private, CGNAT and other non-routable addresses;
- the customer's own public ranges (Settings → Customer IP ranges);
- single-label host names and domains under the internal suffixes in Settings (add the customer's AD and intranet
  domains before the first real run);
- user names, rule names, tenant names or anything else from the logs.

Such indicators are marked "Internal · not sent" in the case.

## What an AI investigation sends

Only what the tools return, and only after pseudonymization (see
[Pseudonymization secret](#docs/data/pseudonymization-secret)): user names,
internal IP addresses (as subnet + host aliases), internal host names, firewall rule names, site names and the tenant
name are replaced by aliases before anything leaves the machine. Public indicators (internet IPs, external domains,
URLs, hashes) and threat names are sent as they are: they are what the agent needs to judge. Packet captures are not
sent; payload text is cut to 500 characters.

The proposal comes back with aliases. The tool maps them back for display; the **Real names / As sent to the
model** switch shows either version.

Free-text notes are pseudonymized with every user, address, rule and site the tool knows from the case and its
related cases. A name the tool cannot recognise in a note (for example a colleague's first name) is sent as written,
so keep personal details out of case notes.

**What goes to a search engine** is the query the agent writes. The agent is told to search only public indicators
and threat names. With every provider, every query is checked before anything is sent: a query that holds an
alias (user-, net-, host-, rule-, site-), a user name (`DOMAIN\user`), an internal IP address (private ranges and
the customer networks in Settings), a host under an internal suffix, a rule or site name of the case, or the tenant
name is **refused**, and nothing is sent. `community_context` applies the same check to its indicator. Both check
the query or indicator exactly as the agent wrote it: it is never mapped back from aliases to real names first. With
`gateway`, the search model gets the checked query and nothing of the case.

## Sharing outside the team

Use the **anonymised** Word and Excel files from Reports whenever a file leaves the team. They replace:

- user names (with their AD domain prefix),
- private addresses and the customer's own public ranges (Settings → Customer IP ranges),
- internal host names, firewall rule names, remote-network and service-connection site names,
- the tenant name,

with stable aliases such as `user-3fa2c1`, `rule-5d2a77`, `host-0c4e19.internal`. The same value gets the same alias
in every export from this installation, so readers can still follow one user across files. Public indicators
(attacker IPs, malicious domains, hashes) stay, because they are the useful part.

An internal address gets a two-part alias such as `net-3fa2c1.h-91b0e4`: the `net-` part stands for its subnet (the
/24 of an IPv4 address, the /64 of an IPv6 address) and the `h-` part for the host itself. Two hosts in the same
subnet share the `net-` part, so a reader (or the AI agent) can still see "same subnet" without learning the
address.

For tools or partners that need raw logs, `GET /api/export/logs.csv?tenant=<name>&date_from=…&date_to=…` returns the logs
of a period as an anonymised CSV, without packet captures.

### Pseudonymization secret

Aliases are derived from a secret kept in the local database (keyed HMAC), so nobody can turn an alias back into
the name without it. Settings → **Pseudonymization secret** shows it in plain text, with:

- **Copy**, to carry it to another installation: the same secret gives the same aliases there, so files from both
  can be cross-referenced;
- **Generate new**, a fresh random secret;
- **Set your own…**, any text of at least 8 characters.

Changing the secret changes every alias in every export made afterwards; files exported earlier keep their old
aliases and no longer match new ones. The secret is never written into any export or report.

The non-anonymised report uses real user names; it is meant for the customer, who owns that data.

## The code repository

The repository never holds customer data: no log exports, databases, reports, customer names, user names, domain
prefixes or internal addresses. `.gitignore` blocks data files, `scripts/check_sensitive.py` runs before every push
and in CI, and tests use synthetic data only (reserved IP ranges, `.test` domains).
