# Why this tool exists

A Prisma Access tenant writes tens of thousands of threat logs a month, sometimes hundreds of thousands. Reading
them one by one does not scale, and most of them are noise: parked domains, ad trackers, blocked scans. The few
logs that mean a machine is infected, or that an attack got through, are easy to miss in that volume.

## The problem with the old way

The manual process was:

1. Export the threat logs from Strata Logging Service (SLS) to CSV.
2. Enrich every IP and URL, de-duplicate, and group the threats by user.
3. Review each group on the Prisma Access portal.

That costs hours every month, treats a blocked ad tracker the same as an allowed command-and-control beacon, forgets
last month's decisions, and leaves the customer with a list of logs instead of answers.

## What the tool does instead

| Question | How the tool answers it |
| --- | --- |
| Which of these logs matter? | Groups logs into **cases** (one user/host + one threat) and gives every case a **tier** (P1 act now, P2 review, P3 statistics only) and a 1-99 **score**. You read cases, not logs. |
| Was anything actually hit? | Separates **allowed** from **blocked** traffic, flags likely compromised hosts, and raises a case when the same indicator was blocked in one place but allowed in another. |
| Is this indicator known to be bad? | Looks up IPs, domains, URLs and hashes of P1/P2 cases in ten threat-intel sources, cached for a week. |
| Did we already look at this? | Remembers every verdict. A false positive stays closed next month; a resolved incident that comes back is flagged **recurring**. Allowlist rules close known-harmless cases on every import. |
| Can something do the first reading? | An optional **AI agent** reads one case and proposes a verdict with its reasons. You accept, edit or reject it. |
| What should the customer change? | Detects **policy gaps** (G1-G7) from patterns in the logs, each with evidence and a concrete recommendation. |
| How do we tell the customer? | Groups the cases into findings, then builds a short Word report with actions and an Excel workbook with the detail. |

## Design choices

- **Local only.** Everything runs on the analyst's machine (`http://127.0.0.1:8765`). Logs, verdicts and reports
  live in a local DuckDB file. Two features send data out: enrichment sends public indicators to threat-intel sources,
  and an AI investigation, if you set it up and start one, sends that case to your AI gateway with user names, internal
  addresses and other internal names replaced by aliases. See [Data and privacy](#docs/data).
- **Rules you can read.** Tiers and policy gaps are plain rules, written down in [How logs become cases](#docs/triage-rules) and
  [Policy gaps](#docs/policy-gaps), so every
  decision the tool makes can be explained to the customer. There is no black-box scoring; an AI proposal changes
  nothing until you accept it.
- **Cases are remembered, logs are not.** Raw logs are kept for three months unless you choose longer; cases, verdicts and their history
  are kept for good, so recurring incidents stay visible. Statistics and trends need the raw logs and cover the
  months that are still kept.
- **Blocked still matters.** A blocked threat is not ignored: repeated blocked attacks, and threats blocked in one
  place but allowed in another, are surfaced because they show an infected host or an inconsistent policy.

Read next: [The monthly workflow](#docs/workflow).
