# Close a case

Which verdict to give, what each verdict does, and how to avoid closing the same harmless case every month.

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

Benign and false-positive cases are left out of the report. Only TP resolved cases ask the customer for an action; open
cases are shown as under review. The Trend sheet of the Excel report has the false-positive rate per month. Benign cases
count as decided there, not as false positives, so known, expected activity does not make a signature look noisy.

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

## Look-alikes

A new user or host is a new case, even for a threat you already closed. When an open case shares two or more signals
(the threat signature, an IP, a domain, a URL domain or a file hash) with a case closed as *False positive* or
*Benign*, it is a **look-alike**: the queue says how many there are and can show only them, each one names the closed
case it looks like, and one click closes it with the same verdict. The note names
that case, the signals they share and this case's own logs and actions, then repeats your reason. A reasoning written
by the AI is not repeated, since it tells the other case's story: the note says that this case was not investigated by
itself and where the reasoning is. When the closest match was itself closed as a look-alike, the tool
shows the original case it refers to, so you always land on the case that holds the reason. Nothing
is closed until you click. One shared signal (often just the signature) is not enough. To close such cases on every
import without a click, create an allowlist rule instead.

An open case that shares two or more signals with a *TP resolved* case is the opposite: the same threat may have hit
another user or host. It is flagged in red (*Like confirmed threat CASE-…*), raised to **P1** with "looks like CASE-…,
a confirmed threat" in its reason, and never offered as a one-click close. Traffic from the internet that was always blocked is flagged but keeps
its tier: one confirmed scanner would otherwise turn every address it tried into a P1. The flag is set again after each import
and each change to or from *TP resolved*. *Risk accepted* is never used as a template: it is scoped to its own host
and approver.

## Allowlist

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
