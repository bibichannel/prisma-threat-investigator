# Page guide

What each page is for, what you see on it and when to use it. Every page has a **How this works** link at the top
that opens the section or page of this guide that explains it best.

## Overview

*For the analyst: what needs doing now, in the selected tenant.*

- **Triage** panel: open P1 and P2 cases (split into new and investigating), a bar with the share of P1/P2 cases
  that have a verdict, and how many cases were new in the last import. **Open the queue** goes to the case queue.
- **Exposure** panel:
  - *Likely compromised hosts*: users/hosts with a P1 case, not counting inbound attacks that were blocked.
  - *Assets attacked from the internet*: internal targets of inbound traffic and how many sources hit them.
  - *High/Critical logs*: a bar split into allowed (red, reached the target) and blocked, so you see at a glance how
    much serious traffic got through. **Compare months on Insights** opens the Insights page.
- **Oldest open P1/P2 cases**: the 10 that have waited longest, so nothing waits forever. The heading says how many
  open P1/P2 cases there are in all and how many cases the tenant has per tier. Order: P1 before P2, then the oldest
  first, then the highest risk score. Cases first seen in the same import have the same age, so after one import
  the list is in score order, not case-number order. **See all cases in the queue** opens the full list.

How the month compares with earlier ones is on Insights, not here.

## Case queue

*Where the investigation happens.*

- Cases are grouped **by user/host** (everything one person or machine did) or **by threat** (one signature across
  users). Groups with the worst case come first.
- Filter by tier, status (open cases by default), category and firewall action. Search by user, threat, category, case
  id, queried domain, URL or source/destination IP.
- A blue banner counts the open **look-alikes** of cases closed as false positive or benign. *Show only these* lists
  them (each with a *Like CASE-…* badge) and *Close N with the same verdict* closes the ones shown; inside a case,
  the banner names the closed case and closes this one in one click. A red banner counts the open cases that look
  like a confirmed threat (*TP resolved*); they are raised to P1 (except traffic from the internet that was always blocked)
  and can only be opened, not closed in one click.
- Tick cases or whole groups to set their status in one go.
- **Case details** shows: tier, score and reason; status, notes and history; the follow-up action of each indicator (see
  [Follow-up actions](#docs/triage-rules/follow-up-actions)); MITRE technique; a daily timeline;
  a **traffic flow** diagram; indicators with enrichment verdicts and lookup links (VirusTotal, AbuseIPDB...); a
  suggested playbook; related cases; decoded packet captures; and the newest 200 evidence logs.
- The **AI investigation** tab of the case lets an AI agent read the case and propose a verdict, which you accept, edit or
  reject. See [AI investigation](#docs/ai-investigation).
- **Related cases** (cases that share an indicator or the threat signature) open as a **topology** in three
  columns, read left to right like the traffic flow: 1 cases (this one outlined), 2 the threats they are about, 3 the
  indicators they share, with the threat-intel verdict. Lines from a case are coloured by what the firewall did
  (red let through, orange sinkholed, green blocked) and are as wide as their log count; grey lines join a threat to
  the indicators in its logs. A red banner names every case that let a shared indicator through, with the rule, and a
  table gives per indicator how many cases share it and how many logs were let through or stopped. Click a case to
  open it. **List** shows the same cases as a list, where several can be ticked and changed at once. Pick shared
  signals to tick the open cases sharing all of them (with none picked, those sharing two or more), and pick firewall
  actions to tick only cases whose logs all had one of those actions (say, only the blocked ones).
- **Traffic flow**: every log of the case in four columns, with a badge saying whether it is *outbound* (internal
  network → internet) or *inbound* (internet → internal server). 1: location (for outbound, the Prisma Access site or
  region the user connected through; for inbound, the attacker's country); 2: source IPs (the user's machines, or the
  attacking IPs); 3: what Prisma Access decided (application and action); 4: where the traffic went (domains for DNS
  and URLs, base domains in proxy/VPN and noise cases, otherwise IP:port; for inbound, the targeted server with its
  Prisma Access location), with the threat-intel verdict once enriched. Red was let through (alert/allow), orange
  was sinkholed, green was blocked; band and bar width = number of logs. The five busiest locations, six busiest
  sources and ten busiest destinations are shown, the rest folded into "other". The matched security rule is listed
  under the diagram, with a warning when only a built-in default rule (intrazone/interzone-default) covered the
  traffic. Click a row to filter the evidence table.
- **Packets**: the SLS "Packet" column is decoded (addresses, ports, TCP flags, TTL, payload as text or hex, HTTP
  request fields, and URLs/IPs/commands found in the payload). Download all of a case's packets as a `.pcap` for
  Wireshark.
- **Allowlist…** opens the allowlist editor from the case (see below).

### Allowlist

For cases that are harmless and will keep coming back: an internal vulnerability scanner, a business site that
trips a signature, a known file.

- A rule combines **signals**: threat, category, user/host, domain, URL, IP, hash. A log matches a rule only when it
  matches **every** signal in it.
- A rule needs **at least two signals**, one of which must be an indicator or the user/host. A file hash alone is
  enough. A threat or category alone is refused: it would hide the same signature everywhere.
- **Preview** shows which open cases the rule would close. A case closes only when **all** of its logs are
  explained by the allowlist.
- Closing marks the cases *Benign* with a note naming the rule and your reason. Cases closed by a rule before
  this change keep their *False positive* status.
- Rules apply again on every import, so new matching cases close automatically. They are listed in Settings.
  Removing a rule does **not** reopen cases.

## Search

One box for an IP, domain, URL, file hash, user, threat name or case id. It searches cases and raw logs, including
decoded packet payloads, across tenants. Filter by tenant, tier, action and dates.

Raw logs are kept for 3 months unless Settings says longer. A case whose logs have all been deleted is still found by its case id, user/host or
threat name, but not by the domains, URLs, hashes, attacker IPs or payloads that were only in the deleted logs.

## Insights

*For the analyst: how does this month compare?* The chosen month against the months before it. Pick the month, how many
months to compare (3, 6 or 12) and optionally a Prisma Access location; every figure follows all three. The figures
are worked out from the raw logs, so it covers only the logs still kept: 92 days unless Settings says longer (see [Data and privacy](#docs/data)).

- **Four figures with a bar per month**: High/Critical let through, other threats let through, P1 cases, and
  users/hosts with a P1 or P2 case. The badge is the change against the month before. Cases count with the tier they
  had before any verdict, so closing last month's false positives does not make this month look worse.
- **What is new, what keeps coming back, what is gone**: users with a P1/P2 case (events per month), malicious domains
  (users who looked them up) and other threats (events). The list shows the most urgent of each kind; choose one kind
  to see up to 10 per status. Select a row to open its cases in the queue, with their logs.
  - *New*: not seen in the earlier months shown. *Back again*: not seen the month before, but earlier.
  - *Every month*, or the number of months in a row.
  - *Gone*: seen the month before, not in this one. While the month is still in progress it says *Not so far*.
- **What still gets through, and the fix**: the [policy gaps](#docs/policy-gaps) of the month, the one that stops the most
  serious traffic first, with how many months in a row each was found. Select one for its evidence, rules and cases.
- **Locations** (threats let through) and **Attacks from the internet** (events per source country).

**What is left out.** Proxy/VPN lookups, low-value DNS, protocol anomalies and invalid requests to the proxy are noise: a few users
can make most of the logs that way. They are not in the figures, and the last line says how many events that is. Proxy/VPN
users with a P1/P2 case are still in the list of users, and High/Critical events that were let through always count.

**Comparing fairly.** When the newest month's logs stop early, the figures, locations and countries count the same days of every
month, and the page says so. The list of users, domains and threats counts earlier months in full, so something seen late last
month is not called new. A month without logs shows a dash. A month whose first logs are already deleted
shows a dash in the figures.

Statistics per category, technique, severity and day are in the Excel report.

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

## Import logs

Upload a CSV or XLSX export from Strata Logging Service for one tenant. See
[The monthly workflow](#docs/workflow) for what happens on import. The import list shows rows added, duplicates
skipped and rows older than the logs kept for the tenant.

## Settings

- **AI investigation**: the AI gateway, its token and headers, the models with their prices, the monthly budget and the
  token cap per run, how the agent searches the web, this month's spend, and the export of runs. See
  [AI investigation](#docs/ai-investigation).
- **API keys** for the threat-intel sources (stored in the local database, never shown again).
- **Sources**: which threat-intel sources are active and which still need a key, with a link to sign up.
- **Privacy and automation**:
  - *Internal domain suffixes*: the customer's AD and intranet domains. Indicators under them are never sent out.
  - *Customer IP ranges*: the customer's own public ranges. Never sent out, and anonymised in exports. Fill this in
    before sharing anonymised files.
  - *Enrich P1/P2 IOCs automatically after each import*.
- **Raw log retention**: how long each tenant's raw logs are kept: 3 (default), 6, 12 or 24 months, or everything. A
  shorter period says how many logs it deletes before you save. See [Data and privacy](#docs/data).
- **Pseudonymization secret**: the key behind every alias in anonymised exports, shown in plain text. Copy it to get the
  same aliases on another installation, generate a new one, or set your own (at least 8 characters). Changing it
  changes every alias from then on. See [Data and privacy](#docs/data).
- **TLS verification**: how lookups check certificates (system trust store, a custom CA bundle, or off as a
  temporary workaround behind a TLS-inspecting proxy). It applies to the AI gateway too. See
  [Enrichment](#docs/enrichment).
- **Background run**: progress and errors of the automatic enrichment, and a button to start it now.
- **Allowlist** rules of the tenant, with the option to remove them.
