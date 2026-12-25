# Policy gaps

Cases say what happened to a user. Policy gaps say what the customer should **change** so it stops happening. Each
gap is a pattern in one tenant's logs for a period (and optionally one Prisma Access location) that points at a
security policy to tighten. They are shown on [Insights](#insights) and become policy changes in the report: G1-G4, G6 and G7 as actions in Word, all of them in the Excel sheet Policy changes.

Every gap comes with:

- **Evidence**: number of logs and their share of the period, users/hosts involved, the firewall rules that matched
  most (up to 5), the threat categories, and up to 10 sample cases.
- **Recommendation**: the concrete change in Prisma Access.
- **Effort** (Low/Medium/High for the customer) and **expected effect**, used in the report.
- **Expected reduction**: what would have changed in the period if the recommendation had been in place (see
  below), so the customer can rank the fixes by effort against effect.

## Expected reduction

Each fix acts on the gap's logs in one of three ways:

| Effect | Gaps | Fewer threat events | Fewer allowed events |
| --- | --- | --- | --- |
| Block: the traffic is blocked but still logged, as blocked | G1, G3, G6, G7 | no | yes |
| Remove: the traffic is blocked before it produces these logs | G2 | yes | yes |
| Quiet: the events leave alerting, nothing else changes | G5 | yes | no |

G4 adds inspection rather than removing events, so it shows no reduction. **Fewer allowed events** also says how
many of them were High/Critical. **Cases fully covered** counts the cases whose every log in the period falls under
the fix: they disappear (remove, quiet) or no longer let anything through (block).

The total in the report is computed over all the selected gaps together,
so a log that two gaps cover, for example G1 and G7, is counted once.

The code is in `backend/pti/gaps.py`; each rule is one function, so adding a rule is adding a function.

## G1 · High/Critical threats are only alerted, not blocked

- **Fires when** outbound High/Critical threats had action `alert` or `allow`.
- **Why it matters**: the profile detected the threat and let it through anyway.
- **Recommendation**: set the action for these categories to `reset-both` in the Anti-Spyware, Vulnerability
  Protection and Advanced Threat Prevention profiles of the listed rules, after a week of monitoring for false
  positives.
- Severity High · effort Medium.

## G2 · Proxy/VPN avoidance is only sinkholed at DNS

- **Fires when** there are `dns-proxy` events. Severity High when they are 20% or more of all logs, else Medium.
- **Why it matters**: a DNS sinkhole only stops the lookup. The VPN or unblocker is still installed and can tunnel
  around inspection.
- **Recommendation**: block the URL category `proxy-avoidance-and-anonymizers` and the matching App-IDs, and have
  the users' managers remove the clients.
- Effort Low.

## G3 · Threats from the internet are only alerted

- **Fires when** inbound threats (From Zone `untrust`) were allowed. It names the rules that let through Medium or
  higher, or all of them when there are none.
- **Recommendation**: attach a Vulnerability Protection profile that resets or drops medium severity and above to the
  inbound rules, and review whether each inbound rule is still needed.
- Severity Medium · effort Medium.

## G4 · Encrypted traffic that appears not to be decrypted

- **Fires when** there are "Non-RFC Compliant SSL" threat logs.
- **Why it matters**: threat prevention cannot inspect TLS that is not decrypted.
- **Recommendation**: review the SSL Forward Proxy decryption scope: decrypt high-risk URL categories, exclude only
  what must not be decrypted (pinned apps, privacy categories).
- Severity Medium · effort High.

## G5 · Low-value categories dominate the threat logs

- **Fires when** the noise categories (parked, benign, ad-tracking, new-domain DNS, protocol anomaly) are 20% or
  more of the period's logs. Traffic from the internet does not count.
- **Why it matters**: noise hides real threats and inflates the numbers.
- **Recommendation**: keep the sinkhole action, but exclude these categories from log forwarding or alerting and
  review them only as monthly statistics.
- Severity Low · effort Low.

## G6 · The same indicator is blocked in one place but allowed in another

- **Fires when** an indicator (attacking IP, queried domain, URL domain, file hash) was blocked for some
  users/rules and allowed for others. A case that was mostly blocked does not count: a few stray events are no
  difference between rules. This is the period-wide view of linked escalation.
- **Recommendation**: align the security profiles of the listed rules with the stricter ones.
- Severity High · effort Medium. Lists up to 20 of the indicators.

## G7 · A threat is blocked at one Prisma Access location but allowed at another

- **Fires when** the same threat signature was allowed at one Prisma Access location and blocked at another
  (proxy/VPN and noise left out). What a location did with at least half of the events counts.
- **Why it matters**: usually the profiles attached to Mobile Users, Remote Networks and Service Connections differ.
- **Recommendation**: compare the security profile groups of those policies and apply the stricter action
  everywhere.
- Severity High when any of the allowed traffic was High/Critical, else Medium · effort Medium. Lists the locations
  for up to 20 threats.

## Order

Gaps are listed G1, G6, G7, G2, G3, G4, G5: traffic that got through first, hygiene last.
