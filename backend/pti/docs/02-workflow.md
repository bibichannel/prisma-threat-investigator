# The monthly workflow

This is the investigation process the tool is built around, from the SLS export to the customer report. Each step
names the page that does it.

## 1. Export and import

Export the month's threat logs for one tenant from Strata Logging Service as CSV or XLSX and load it on
[Import logs](#imports). Pick the tenant (saved tenants appear in the list, or type a new name).

On every import the tool:

1. Reads the file, skipping rows it already has (re-importing the same file is safe).
2. Deletes raw logs older than the 3-month window (see [Data and privacy](#docs/data)).
3. Decodes packet captures and indexes their payloads for search.
4. Rebuilds every case of the tenant: grouping, tier, score, linked escalation (see
   [How logs become cases](#docs/triage-rules)). Case ids, statuses and verdicts are kept.
5. Applies the allowlist, closing open cases that are fully explained by a rule.
6. Starts background enrichment of P1/P2 indicators, if it is turned on in Settings.

The file must have at least these SLS columns: Time Generated, Severity, Threat Name Firewall, Threat Category,
Source Address, Action, From Zone. Missing optional columns are reported but do not stop the import.

## 2. See what needs doing

Open [Overview](#overview). It answers "what needs doing now". The Triage panel shows open P1/P2 cases (new vs.
investigating), the share of P1/P2 work that has a verdict and cases new in the last import; the oldest open cases
with their age are listed below it. The Exposure panel shows likely compromised hosts, internal systems attacked from
the internet and High/Critical traffic allowed vs. blocked. Special indicators and the attacked systems in detail are on [Insights](#insights).

## 3. Triage the queue

Work through the [Case queue](#queue), P1 first. Cases are grouped by user/host, or by threat to handle one
signature across many users. For each case:

1. Open it and read **why** it got its tier (the reason line), the timeline and the evidence logs.
2. Check the indicators and their enrichment results; use the lookup links for a deeper look.
3. Follow the suggested playbook (EDR scan, isolate, reset password, confirm with the app owner...).
4. Look at **related cases** (same indicator or same threat): often one finding explains several cases.
5. Optional: on the **AI investigation** tab, let the AI agent propose a verdict, then accept, edit or reject it. See
   [AI investigation](#docs/ai-investigation).
6. Set a status and write a note: *Investigating*, then a verdict (*TP resolved*, *Benign*, *False positive*,
   *Risk accepted*). See [How to close a case](#docs/triage-rules/how-to-close-a-case) for which one to pick.
7. Check the **follow-up action** of each indicator (Block, Clean host...) and change it where you know better. See
   [Follow-up actions](#docs/triage-rules/follow-up-actions).

Bulk actions save time: tick several cases (or a whole group) and set their status at once, or tick related cases
from inside a case. If a case is harmless and will keep coming back (an internal scanner, a known business site),
create an **allowlist rule** from it instead of closing it every month.

## 4. Hunt and check

Use [Search](#search) for any indicator from a ticket, a threat-intel feed or a colleague: IP, domain, URL, hash,
user, threat name or case id, across cases and raw logs (including packet payloads) of the last 3 months.

## 5. Look at the customer view

[Insights](#insights) is the customer's view of the month: KPIs compared with last month, a trend over the months
whose raw logs are kept, the policy gaps with evidence and recommendations, Prisma Access locations, a threat map and patterns by category, time and
MITRE technique.

## 6. Report

On [Reports](#reports) pick the month (and optionally one Prisma Access location). The tool puts every P1/P2 case
of the month, and P3 cases with High or Critical threats, into a **finding**, so there is no case to pick:

1. Work through the warnings: notes that contradict the action, cases without a verdict, a month that is not complete.
2. Go through the findings. Merge two with the same cause, split off a case that is a story of its own, correct the
   wording, and choose what Word explains and what stays in Excel.
3. Download the Word report (overview and actions) and the Excel workbook (every case and its logs). Use the
   anonymised versions when the file leaves the team.

## Cadence

| When | What |
| --- | --- |
| Monthly (weekly later) | Export and import each tenant, triage P1 then P2, report. |
| Every import | Verdicts carry over; allowlist re-applied; enrichment of new P1/P2 indicators. |
| Next month | Check *Recurring* cases and *+N since verdict* badges; follow up last month's policy gaps (*Earlier actions* in the report). |
