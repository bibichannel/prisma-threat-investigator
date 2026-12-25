# Investigate a case

What a case shows and how to read it. How logs become a case, and why it has its tier, is in
[How logs become cases](#docs/triage-rules).

## What a case shows

The case opens in a panel. It shows: tier, score and reason; status, notes and history; the follow-up action of each
indicator (see [Follow-up actions](#docs/closing/follow-up-actions)); MITRE technique; the **daily activity** chart; a
**traffic flow** diagram; indicators with enrichment verdicts and lookup links (VirusTotal, AbuseIPDB...); a
suggested playbook; related cases; decoded packet captures; and the newest 200 evidence logs.

"Enrich now" and "Refresh (ignore cache)" look up the indicators in the threat-intel sources: see
[Look up one case](#docs/enrichment/look-up-one-case).

The **AI investigation** tab lets an AI agent read the case and propose a verdict: see
[Investigate with AI](#docs/ai-investigation). **Allowlist…** opens the allowlist editor from the case: see
[Allowlist](#docs/closing/allowlist).

## Daily activity

One bar per calendar day (UTC), from the first to the last day with logs. A day without logs stays empty, so bursts and
quiet periods show at a glance. Point at a day to see its date and number of logs. The chart is drawn from the logs
still in the database: days deleted by the [log retention](#docs/data/retention) are not in it.

## Traffic flow

Every log of the case in four columns, with a badge saying whether it is *outbound* (internal network → internet) or
*inbound* (internet → internal server):

1. **Location**: for outbound, the Prisma Access site or region the user connected through; for inbound, the attacker's
   country.
2. **Source IPs**: the user's machines, or the attacking IPs.
3. **What Prisma Access decided**: application and action.
4. **Where the traffic went**: domains for DNS and URLs (base domains in proxy/VPN and noise cases), otherwise IP:port;
   for inbound, the targeted server with its Prisma Access location. It carries the threat-intel verdict once enriched.

Red was let through (alert/allow), orange was sinkholed, green was blocked; band and bar width = number of logs. The five
busiest locations, six busiest sources and ten busiest destinations are shown, the rest folded into "other". The matched
security rule is listed under the diagram, with a warning when only a built-in default rule (intrazone/interzone-default)
covered the traffic. Click a row to filter the evidence table.

## Related cases

A case lists every other case of the tenant that shares a signal with it: one of its indicators (IP, domain, URL,
hash) or the same threat signature. Cases sharing more signals come first.

They open as a **topology** of the 20 cases sharing most signals, open or closed, in three
columns, read left to right like the traffic flow: 1 cases (this one outlined), 2 the threats they are about, 3 the
indicators they share, with the threat-intel verdict. Lines from a case are coloured by what the firewall did
(red let through, orange sinkholed, green blocked) and are as wide as their log count; grey lines join a threat to
the indicators in its logs. A red banner names every case that let a shared indicator through, with the rule, and a
table gives per indicator how many cases share it and how many logs were let through or stopped. Click a case to
open it.

**List** shows all of them, 10 per page: first the open ones, with **Closed** and **All** one click away. Several can be
ticked and changed at once, also closed ones to reopen them. Pick shared
signals to tick the open cases sharing all of them (with none picked, those sharing two or more), and pick firewall
actions to tick only cases whose logs all had one of those actions (say, only the blocked ones).
The tick covers every page, and a line says how many ticked cases are not on the page you see.
The firewall action is not a signal, because nearly every case shares one: it only narrows the tick.

## Packets

The SLS "Packet" column is decoded (addresses, ports, TCP flags, TTL, payload as text or hex, HTTP
request fields, and URLs/IPs/commands found in the payload). Download all of a case's packets as a `.pcap` for
Wireshark.

## Search

One box for an IP, domain, URL, file hash, user, threat name or case id. It searches cases and raw logs, including
decoded packet payloads, across tenants. Filter by tenant, tier, action and dates.

Raw logs are kept for 3 months unless Settings says longer. A case whose logs have all been deleted is still found by its case id, user/host or
threat name, but not by the domains, URLs, hashes, attacker IPs or payloads that were only in the deleted logs.
