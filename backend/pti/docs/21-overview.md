# Overview and case queue

Where the day starts: what needs doing now, and the list of cases to work through. Every page of the tool has a
**How this works** link at the top that opens the part of this guide that explains it best.

## Overview

*For the analyst: what needs doing now, in the selected tenant.*

- **Triage** panel: open P1 and P2 cases (split into new and investigating), a bar with the share of P1/P2 cases
  that have a verdict, and how many cases were new in the last import. **Open the queue** goes to the case queue.
- **Exposure** panel:
  - *Likely compromised hosts*: users/hosts with a P1 case, not counting inbound attacks that were blocked.
  - *Assets attacked from the internet*: internal targets of inbound traffic and how many sources hit them.
  - *High/Critical logs*: a bar split into allowed (red, reached the target) and blocked, so you see at a glance how
    much serious traffic got through. **Details on Insights** opens the Insights page.
- **Oldest open P1/P2 cases**: the 10 that have waited longest, so nothing waits forever. The heading says how many
  open P1/P2 cases there are in all and how many cases the tenant has per tier. Order: P1 before P2, then the oldest
  first, then the highest risk score. Cases first seen in the same import have the same age, so after one import
  the list is in score order, not case-number order. **See all cases in the queue** opens the full list.

Special IOCs, inbound targets, daily logs, top log sources and trends are on Insights, not here.

## Case queue

*The list of cases to work through.*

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
- Click a case to open it: see [Investigate a case](#docs/case).
