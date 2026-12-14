# How logs become cases

The core of the tool: how thousands of logs turn into a short list of cases, each with a tier, a score and a
reason. The code is in `backend/pti/cases.py` and `backend/pti/verdicts.py`.

## Grouping: what a case is

A case is **one entity + one threat category + one threat signature**, in one tenant, over all time.

- **Entity** is the source user, or the source IP when there is no user. User names are normalised so one account
  is one entity: lower case, spaces trimmed, and a UPN `user@corp.example` becomes `corp\user` (the first label of
  its domain is taken as the prefix). The same name under two different prefixes stays two entities. "IP:port"
  values, which inbound logs carry in Source User, are not people and are ignored.
- **Inbound traffic** (From Zone `untrust`) is grouped by the internal **target** instead, shown as
  `Internet → <destination IP>`, because the attacker's address changes but the exposed system does not.
- **Proxy/VPN avoidance** (`dns-proxy`): all such domains of one entity form a single case,
  "Proxy/VPN avoidance (all domains)", so one VPN extension does not create fifty cases.

**Queried domains.** DNS-security events carry the queried domain in "File Name". Domains are grouped by their base
domain (the registrable part, per the Public Suffix List, e.g. `a.b.example.co.uk` → `example.co.uk`) in proxy/VPN
and noise cases: a case that touches several hosts of one site lists the site once as an IOC, with the number of
subdomains, so VPN services do not flood the list or the enrichment quota. Threat cases (malware, C2, phishing...)
keep every host, because a C2 subdomain on an otherwise clean site is the indicator. Hosts under the internal
suffixes set in Settings are never folded into a site. IOCs and domain counts cover every log of the case, not only
the evidence shown; "Enrich now" and reports take the 50 busiest.

Because a case spans all time, next month's logs for the same user and threat land in the same case, which keeps its
id, status and history.

## Tiers

Rules are applied top to bottom; the first match wins.

| Order | Condition | Tier |
| --- | --- | --- |
| 1 | Inbound and blocked: High/Critical repeated at least 3 times | P2 |
| 1 | Inbound and blocked: anything else | P3 |
| 2 | Category is `dns-c2`, `botnet`, `dns-malware`, `cryptominer`, `dns-phishing` or `hacktool` | P1 |
| 2 | WildFire flagged a malicious file (subtype `wildfire-virus`) | P1 |
| 2 | High/Critical traffic that was allowed (action `alert`) | P1 |
| 3 | Category is `dns-proxy`, `grayware`, `dns-grayware`, `ddns`, `dns-ddns`, `insecure-credentials`, `brute-force`, `code-execution`, `inline-cloud-exploit`, `overflow`, `info-leak` or `pe` | P2 |
| 3 | Repeated at least 50 times, unless it is a noise category | P2 |
| 4 | Everything else, including the noise categories `dns-parked`, `dns-benign`, `dns-adtracking`, `dns-new-domain`, `protocol-anomaly` | P3 |

What the tiers mean:

- **P1 · Act now**: a host is probably infected, or a high-severity threat got through. Investigate the same day.
- **P2 · Review**: policy violations, risky software, repeated activity. Review during the monthly triage.
- **P3 · Stats only**: noise and blocked one-offs. Counted in statistics and the report, not investigated.

Why blocked inbound attacks are P3/P2 and not P1: the firewall did its job. They become P2 only when a High/Critical
attack keeps hitting the same system (3 times or more), which is worth an EDL entry or a patch check.

## Score

Within a tier, the 1-99 score sorts cases so the worst come first. It never moves a case between tiers:
P1 scores 70-99, P2 scores 40-69, P3 scores 1-39.

The raw points that feed it:

| Signal | Points |
| --- | --- |
| Top severity | Critical 40, High 30, Medium 15, Low 6, Informational 2 |
| Allowed | +15 if High/Critical and allowed, +8 if allowed otherwise |
| Malware category | +45 for `dns-c2` and `botnet`; +35 for other P1 categories and WildFire malware |
| Proxy/VPN | +10 |
| Repetition | up to +15 (logarithmic in the number of logs) |
| Persistence | up to +10 (one point per 3 distinct days) |
| Noise category | -15 |

## The reason line

Every case says why it got its tier, for example *"traffic was allowed (action=alert); repeated 63 times; top
severity High"*. Use it to explain the decision to the customer.

## Linked escalation

An indicator (the attacking IP of inbound traffic, a queried domain, a URL domain or a file hash) that was **blocked
in one case but allowed in another** points at inconsistent protection. The tool raises:

- the case where it was **allowed** to at least **P1** (score at least 75): *"x was blocked for A but allowed here"*;
- the case where it was **blocked** to at least **P2** (score at least 45): *"x was allowed for B"*.

Proxy/VPN and noise categories are left out. The same pattern, seen across the whole period, is policy gap G6.

## Statuses and verdicts

| Status | Meaning |
| --- | --- |
| New | Not looked at yet. |
| Investigating | Someone is on it. |
| TP resolved | A real threat, handled. |
| False positive | Not a threat. The case drops to P3 with a score of at most 39, and the reason keeps the original tier. |
| Risk accepted | A real finding the customer chose to accept. |

*New* and *Investigating* are **open**. The other three are **verdicts**. Every change is kept in the case history
with the time, the note and the OS account that made it.

A verdict remembers the case's log count at that moment, so later imports stay visible:

- **+N since verdict**: N new logs arrived after a verdict. For a false positive this is a hint to re-check.
- **Recurring**: a *TP resolved* case received new logs. The threat came back; reopen it.

## Related cases

A case lists up to 20 other cases of the tenant that share a signal with it: one of its indicators (IP, domain, URL,
hash) or the same threat signature. Cases sharing more signals come first. Tick them to close them together.
