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
| 2 | High/Critical traffic that was allowed (action `alert` or `allow`) | P1 |
| 3 | Category is `dns-proxy`, `grayware`, `dns-grayware`, `ddns`, `dns-ddns`, `insecure-credentials`, `brute-force`, `code-execution`, `inline-cloud-exploit`, `overflow`, `info-leak` or `pe` | P2 |
| 3 | Repeated at least 50 times, unless it is a noise category | P2 |
| 4 | Everything else, including the noise categories `dns-parked`, `dns-benign`, `dns-adtracking`, `dns-new-domain`, `protocol-anomaly` | P3 |

What the tiers mean:

- **P1 · Act now**: a host is probably infected, or a high-severity threat got through. Investigate the same day.
- **P2 · Review**: policy violations, risky software, repeated activity. Review during the monthly triage.
- **P3 · Stats only**: noise and blocked one-offs. Counted in statistics, not investigated. Those with High or Critical
  events are also listed in the [report](#reports).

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
| Benign | The detection was right, but the activity is expected and authorised, so it is not a threat. The case drops to P3 with a score of at most 39, and the reason keeps the original tier. |
| False positive | The detection was wrong: the traffic is not what the signature says. The case drops to P3 with a score of at most 39, and the reason keeps the original tier. |
| Risk accepted | A real finding the customer chose to accept. |

*New* and *Investigating* are **open**. The other four are **verdicts**. Every change is kept in the case history
with the time, the note and the OS account that made it.

A verdict remembers the case's log count at that moment, so later imports stay visible:

- **+N since verdict**: N new logs arrived after a verdict. For a false positive or a benign case this is a hint to
  re-check.
- **Recurring**: a *TP resolved* case received new logs. The threat came back; reopen it.

A new user or host is a new case, even for a threat you already closed. When an open case shares two or more signals
(the threat signature, an IP, a domain, a URL domain or a file hash) with a case closed as *False positive* or
*Benign*, it is a **look-alike**: the queue says how many there are and can show only them, each one names the closed
case it looks like, and one click closes it with the same verdict and the note "Same as CASE-…: <its note>". Nothing
is closed until you click. One shared signal (often just the signature) is not enough. To close such cases on every
import without a click, create an allowlist rule instead.

An open case that shares two or more signals with a *TP resolved* case is the opposite: the same threat may have hit
another user or host. It is flagged in red (*Like confirmed threat CASE-…*), raised to **P1** with "looks like CASE-…,
a confirmed threat" in its reason, and never offered as a one-click close. Traffic from the internet that was always blocked is flagged but keeps
its tier: one confirmed scanner would otherwise turn every address it tried into a P1. The flag is set again after each import
and each change to or from *TP resolved*. *Risk accepted* is never used as a template: it is scoped to its own host
and approver.

Benign and false-positive cases are left out of the report. Only TP resolved cases ask the customer for an action; open cases are shown as under review. The monthly trend shows the false-positive rate
and the benign rate separately, so a noisy signature (false positives) is not mixed up with known, expected activity
(benign).

## How to close a case

Answer three questions in order. The first "yes" gives the verdict.

1. **Did the detection get it wrong?** The signature fired, but the traffic is not what it claims: a known-good
   file matched a generic antivirus signature, a business domain is in the wrong URL category, a normal software
   update looks like an exploit. → **False positive**.
2. **Is it real, but expected and authorised?** The signature is right about what happened, and someone with
   authority asked for it or owns it: the IT vulnerability scanner, an approved penetration test, the security team
   downloading a test file, a sanctioned admin tool. → **Benign**.
3. **Is it a real threat or an unwanted action?** Malware, a C2 callback, a phishing click, a policy violation.
   - You dealt with it (host cleaned or isolated, password reset, policy tightened). → **TP resolved**.
   - The customer decided to live with it (a legacy server that cannot be patched, a tool the business keeps
     despite the risk). → **Risk accepted**. Name who accepted it.

If you cannot tell yet, keep the case *Investigating* and write what you are waiting for. Do not close a case as
benign or false positive only because it was blocked: a blocked malware download still means the host tried.

### Benign or false positive?

| | Benign | False positive |
| --- | --- | --- |
| Is the detection correct? | Yes | No |
| Did the activity happen? | Yes, and it is allowed | It happened, but it is not what the signature says |
| What to do next | Nothing, or an allowlist rule if it repeats every month (rules close cases as Benign) | Report the signature to the vendor or adjust the profile |
| Typical note | Who owns it and where it was approved | Why the signature is wrong, with the evidence |

### Examples

| Case | Verdict | Note to write |
| --- | --- | --- |
| `Internet → 192.0.2.10`, many *Web App Scanner* logs from `203.0.113.80` | Benign | "Source is the quarterly external scan by the security vendor, ticket SEC-123, window 1-3 Nov." |
| `corp\bob`, *Eicar Test File*, blocked | Benign | "Bob is on the security team, testing the antivirus profile, confirmed by chat." |
| `corp\amy`, *spyware* on `cdn.example.test`, allowed | False positive | "Domain is the vendor's software update CDN; VirusTotal 0/90; the signature matches a generic header." |
| `corp\dave`, *dns-c2* to a malware domain, sinkholed | TP resolved | "EDR found an unknown process; host isolated and reimaged, password reset." |
| `corp\carol`, *Hola VPN* allowed every day | Risk accepted, or TP resolved | Risk accepted if the manager approved it in writing ("approved by IT manager until 31 Dec"); TP resolved once the app is removed or blocked by policy. Not benign unless the company sanctions the tool. |
| `192.0.2.53`, *dns-proxy* alerts from the internal DNS server | Benign | "Internal resolver forwarding client queries; the clients behind it have their own cases." |

Always write a note. Next month, when a case shows *+N since verdict*, the note is the only record of why it was
closed.

### Cases closed before Benign existed

Adding *Benign* did not change any case. Cases you closed earlier keep their status, tier and history. If you
closed a case as *False positive* that was really expected activity, open it and set it to *Benign* with a note;
the history keeps both entries. The "new logs since verdict" count then starts again from that moment.

## Related cases

A case lists up to 20 other cases of the tenant that share a signal with it: one of its indicators (IP, domain, URL,
hash) or the same threat signature. Cases sharing more signals come first. Tick them to close them together: by hand,
or all open cases sharing every signal you pick. The firewall action is not a signal (nearly every case shares one), so it
only narrows that tick to cases whose logs all had one of the picked actions.

## Follow-up actions

Each indicator of a case (IP, domain, URL, hash) gets one short action, so the customer can filter the list and group
the same kind of work. The tool suggests it; open the case to change it for one indicator, or reset it to the
suggestion. A case shows the strongest action of its indicators, in this order:

| Action | Suggested when |
| --- | --- |
| **Block** | The case is TP resolved and the firewall let this indicator through (`alert`/`allow`). Add the target to a block list on Prisma Access. |
| **Clean host** | The case is TP resolved but the firewall already blocked or sinkholed the indicator. A deny rule adds nothing; the device that reached out may be infected. |
| **Investigate** | The case is open and the traffic reached its target. Confirm with the user or the application owner; a TP verdict turns it into Block. |
| **Further review** | The case is open and the firewall blocked the traffic. |
| **Tune policy** | Proxy/VPN avoidance (`dns-proxy`): fixed by blocking the category and App-IDs (gap G2), not indicator by indicator. |
| **No action** | The case is closed as false positive, benign or accepted risk, or it is an inbound attack the firewall blocked. |

A threat-intel verdict alone never suggests Block: blocking follows a confirmed verdict. Internal hosts and indicators
found only in a packet payload get no row, since no log says what the firewall did with them.

**Was the block applied?** A Block is checked against later imports. When the same indicator is still let through after
the block was recommended (after the newest log seen at the TP verdict, or when the analyst chose Block), the row says
"Block recommended 2026-11, still allowed (N logs since)", and the report says so too: in Word under *Earlier actions* and in Excel in the *Follow-up* column of the Indicators sheet.

