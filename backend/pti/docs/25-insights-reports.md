# Insights and reports

The customer's side of the work: how the month went, and the files you send.

## Insights

*For the customer: is it getting better?* Pick a month and optionally a Prisma Access location. The page has two
tabs, **Cases** (opens first) and **Logs**; each tab shows its count for the month. Cards marked *All months*
cover every log of the tenant; the month and location filters do not apply to them.

**Cases**

- **KPIs** compared with the month before: P1 and P2 cases, median time to verdict (hours from a case's first import
  to its verdict), false-positive rate.
- **Trend**: P1+P2 cases, false-positive rate, benign rate, median time to verdict. A trend is worked out from the raw
  logs, so it covers only the 92 days still kept; the oldest month in it is usually incomplete.
- MITRE ATT&CK techniques (cases per technique).
- **Rising since last month**: MITRE techniques and threat names (malware families) with logs this month and the
  month before, the change, and a *New* badge for entries the month before did not have. Biggest rise first. Noise
  categories are left out of both, and proxy/VPN avoidance out of the threat names (it shows as technique T1090).
- *All months*: **Special IOCs**, indicators from P1/P2 cases and from packet payloads of any case (proxy/VPN and
  noise left out).

**Logs**

- **KPIs**: threat logs, High/Critical allowed and blocked, number of policy gaps.
- **Trend**: threat logs, High/Critical allowed.
- **Policy gaps** G1-G7 with evidence and recommendations, and the expected reduction if every fix had been in place
  (see [Policy gaps](#docs/policy-gaps)).
- **Where threats hit**: Prisma Access locations table, and a threat map of source countries of inbound attacks or
  destination countries of allowed threat traffic, from the SLS location columns.
- **Statistics**: categories, weekday × hour pattern, severity × action, top users.
- *All months*: inbound attacks by target, daily logs per tier, top log sources.

## Reports

Pick a month, and optionally a Prisma Access location for a site report, to create a **draft** and review it. The
draft holds every P1 and P2 case, and every P3 case with High or Critical events, that is not benign or a false
positive. They are grouped into **findings**: cases with the same cause. A stopped P3 case is listed as *stopped, no
review needed*: it keeps its tier and needs no verdict. A case goes into the first group that fits:

1. **Same user**: one user looked up 3 or more different malicious domains. The cause is on that device.
2. **Same domain**: two or more users looked up the same malicious domain. The cause is shared. Domains
   with fewer than five users each are put together in one finding, unless you merged, edited or placed them yourself.
3. **Same policy gap**: the case is explained by gap G1, G2, G3 or G4.
4. **Outbound and let through**: other events that left the network, P3 cases included.
5. **Same kind of threat**: the rest, by category.

On the review screen:

- **Warnings** come first: a note that says no action is needed on a case whose finding asks for one, cases without a
  verdict (exported as *under review*), and a month whose logs stop early.
- **Word + Excel / Excel only** decides whether Word explains the finding or gives it one line. The tool explains up to
  7 findings that need something from the customer, those that let traffic through first.
- **Edit text and cases** changes the title, what was seen, what it means and the action, opens a case, or splits ticked
  cases into a finding of their own. Tick findings to merge them. Your edits stay when you import more logs.
- **Policy changes**: untick one to leave it out of both files.
- **Title** and **Your own words**: the report's title, and an optional text shown on page 1 of Word under the summary.

Then download:

- **Word report** (English, about two pages): the month at a glance with events and cases by severity, what we need
  from you (each action with its priority and when it is done), and what we found. A user is named only where the
  customer must act on that user.
- **Excel workbook**: Start here, Actions (owner, status, due date and comment are for the customer to fill in),
  Findings, Cases, Indicators, Evidence logs (the newest 2,000 per case, 100,000 in all), Policy changes, Statistics,
  Trend, Locations, Countries, Guide.
- **Anonymised Word / Excel**: the same with users, internal addresses, host names, rule and site names replaced by
  stable aliases. Use these whenever the file leaves the team.

A case spans every month its user and threat were seen, so its verdict carries over. In a report, a case's logs,
days, dates, actions and severity count only the report month (and location); a case first seen earlier adds "First
seen …; N events since then", and the Excel Cases sheet adds *First seen (ever)* and *Logs (ever)*.
