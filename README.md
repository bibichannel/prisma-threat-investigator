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

## Usage

The same guide, in more depth (why the tool exists, the monthly workflow, tier and policy-gap rules, enrichment,
data handling, glossary), is built into the app under **Help → How it works**, and every page links to its
section. The pages are Markdown files in `backend/pti/docs/`; `tests/test_docs.py` fails when they fall out of
step with the rules in the code.


1. **Import logs**: pick a tenant and a CSV/XLSX export from SLS. Re-importing the same file does not create duplicate logs.
   Raw logs are kept for 3 months back from the tenant's newest log; older logs are deleted after each import, while
   cases, verdicts and their history (including how many logs a case had) are kept for good.
2. **Overview** (analyst, "what needs doing now"): open P1/P2 cases (new vs investigating), the oldest open
   cases with their age, cases new in the last import, the share of P1/P2 cases with a verdict, and exposure
   (likely compromised hosts, assets attacked from the internet, High/Critical allowed vs blocked).
3. **Insights** (customer, "is it getting better"): per month and optionally per Prisma Access location, KPIs
   compared with the month before, a trend over the months whose raw logs are kept (threat logs, High/Critical
   allowed, P1+P2 cases, false-positive and benign rate, median hours from a case's first import to its verdict),
   the policy gaps (High/Critical only alerted, proxy/VPN
   only sinkholed, inbound threats only alerted, undecrypted TLS, noise categories, an indicator blocked in one
   place but allowed in another, a threat blocked at one Prisma Access location but allowed at another) with
   evidence and a recommendation, a table of Prisma Access locations, a threat map (source countries of inbound
   attacks, or destination countries of allowed threat traffic, from the SLS location columns), categories,
   weekday × hour pattern, severity × action, MITRE techniques, top users, special IOCs, inbound targets, daily
   logs per tier and top log sources.
4. **Reports**: pick a month, and optionally a Prisma Access location for a site report, to get a draft (P1 and
   P2 cases of the month grouped into findings by cause). Review the findings: fix the warnings, merge or split,
   edit the wording, choose what Word explains. Then download an English **Word document** of about two pages (the
   month at a glance, actions with their done-when, findings) and an **Excel workbook** with everything behind it
   (Actions, Findings, Cases, Indicators, Evidence logs, Policy changes, Statistics, Trend, Locations, Countries).
5. **Search**: one box for IP, domain, URL, file hash, user, threat name or case ID, across cases and raw logs
   (including decoded packet payloads), filtered by tenant, tier, action and dates. It looks through the raw logs, so
   it does not find a case whose logs have all been deleted after 3 months; the case queue still does.
6. **Case queue**: cases grouped by user/host or by threat, filtered by tier, searchable by user/threat/case ID.
   Tick cases (or a whole group) to change their status in one go without opening them.
   Open a case to see why it got its tier, MITRE mapping, IOCs (with VirusTotal, AbuseIPDB… lookup links),
   a suggested playbook, related cases (same IOC or same threat, the ones sharing most signals first; tick them
   to close them together), and the evidence logs. Packet captures from the SLS "Packet" column are decoded
   (addresses, ports, flags, payload as text/hex, HTTP fields, URLs/IPs/commands in the payload) and can be
   downloaded as a `.pcap` for Wireshark. Each indicator gets a suggested follow-up action (Block, Clean host…) that
   you can change. The **AI investigation** tab lets an AI agent propose a verdict, which you accept, edit or reject;
   it needs an AI gateway in Settings.
7. **Allowlist**: from a case, pick at least two signals (threat, category, user/host, domain, URL, IP), one of
   them an indicator or the user/host (a file hash alone is enough), preview which open cases it explains, and close them as benign. A case closes
   only when every one of its logs matches the rule. Rules also apply to later imports and are listed in
   Settings; removing a rule does not reopen cases.

## Tier rules

| Tier | Condition |
| --- | --- |
| P1 · Act now | dns-c2, botnet, dns-malware, cryptominer, phishing, hacktool, WildFire virus, or High/Critical that was allowed (action `alert` or `allow`). Does not apply to blocked inbound attacks. |
| P2 · Review | Proxy/VPN, grayware, brute force, exploit; blocked inbound High/Critical repeated ≥ 3 times; or repeated ≥ 50 times. |
| P3 · Stats only | Everything else (dns-parked, benign, adtracking, protocol anomaly…). |

A case can also be raised because its indicator was treated differently elsewhere, or because it looks like a confirmed
threat. The full rules are in `backend/pti/docs/03-triage-rules.md`.

## Development

```bash
pip install -e ".[dev]"
pytest -q                       # tests through the HTTP API with synthetic data (tests/fakelog.py)
(cd frontend && npm run dev)    # dev UI, proxies /api to the backend on port 8765
```

## Enrichment

Settings → API keys (stored in the local DuckDB file, never returned by the API; or set `PTI_KEY_VIRUSTOTAL`,
`PTI_KEY_ABUSEIPDB`, `PTI_KEY_OTX`, `PTI_KEY_ABUSECH`, `PTI_KEY_GREYNOISE`, `PTI_KEY_IPINFO`). Shodan InternetDB,
RDAP, OTX and GreyNoise Community also work without a key. After each import the IOCs of P1/P2 cases are looked
up in the background (up to 300 per run: P1 before P2, allowed before blocked traffic, hashes/URLs before
domains before IPs; paced for free tiers and using at most 80% of each daily quota). Indicators with fresh answers
from every source step aside, so consecutive runs work through the whole list; GreyNoise Community is looked up
only on demand (Enrich now), never by background runs. Any case can be enriched on demand. Answers are cached for
7 days.

What is sent: only public IPs, external domains, URLs and file hashes. Private/CGNAT addresses, single-label
names and domains under the internal suffixes set in Settings (add the customer's AD/intranet domains there)
are never sent, and neither are user names.

## AI investigation

Optional, started by hand for one case at a time. The case is sent to the AI gateway set in Settings after user names,
internal addresses, host, rule and site names and the tenant name are replaced by aliases. The agent only proposes; you
decide. Setup, limits and exactly what is sent: `backend/pti/docs/08-ai-investigation.md`.

## Sharing outside the team

The report editor offers anonymised Word and Excel files. User
names (with their AD domain prefix), private addresses, the customer's own public ranges (Settings → Customer
IP ranges), internal host names, firewall rule names, remote-network/service-connection site names and the
tenant name become stable aliases such as
`user-3fa2c1`, `net-3fa2c1.h-91b0e4` (subnet and host part of an internal address), `rule-5d2a77`; the same value
gets the same alias in every export made with the same pseudonymization secret (Settings → Pseudonymization
secret: copy it, generate a new one or set your own). Public indicators stay. (`GET /api/export/logs.csv` still gives an anonymised raw-log CSV of a period
without packet captures, for tools or partners that need raw logs.)

## Data protection

- `.gitignore` blocks CSV/XLSX/DuckDB files and the `data/`, `exports/`, `reports/` folders.
- `scripts/check_sensitive.py` rejects data files, files over 1 MB and any line matching a regex in
  `.sensitive-patterns` (your own uncommitted file: customer name, AD domain, public IP ranges…).
- `scripts/install-hooks.sh` installs a pre-push hook that runs the check before every push. CI runs it too.
- Tests use synthetic data only: reserved IP ranges and `.test` domains.

## Roadmap

1. ✅ Import, case grouping, scoring, queue, case details, overview.
2. ✅ TP/FP verdicts, linked escalation, search, 3-month retention, month-over-month.
3. ✅ Automatic enrichment (VirusTotal, AbuseIPDB, OTX, abuse.ch, Shodan InternetDB, RDAP, ipinfo; GreyNoise on demand).
4. ✅ Policy gaps, statistics + MITRE, English Word (.docx) + Excel reports.
5. ✅ AI investigation of single cases, follow-up actions per indicator, report per finding.

Open work is in the GitHub issues.
