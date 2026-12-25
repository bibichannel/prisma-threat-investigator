# Overview and case queue

Where the day starts: what needs doing now, and the list of cases to work through. Every page of the tool has a
**How this works** link at the top that opens the part of this guide that explains it best.

## Overview

*For the analyst: what needs doing now, in the selected tenant.*

- **P1/P2 cases**: a ring of the P1 and P2 cases with the number still open in the middle. The list beside it gives
  the open P1 and P2 cases (each with how many are being investigated, if any) and the cases that have a
  verdict. **Open the queue** goes to the case queue.
- **Exposure**, a list of what reached the environment:
  - *High/Critical logs let through*: serious traffic that reached its target, in red when there is any, next to how
    much was blocked.
  - *Likely compromised hosts*: users/hosts with a P1 case, not counting inbound attacks that were blocked. Cases that
    already have a verdict count too, so this number can be higher than the open P1 cases.
  - *Assets attacked from the internet*: internal targets of inbound traffic and how many sources hit them.
  - **Compare months** opens the Insights page.
- **Oldest open P1/P2 cases**: the 10 that have waited longest, so nothing waits forever. The line under the heading
  says how many open P1/P2 cases there are in all. Order: P1 before P2, then the oldest
  first, then the highest risk score. Age counts from the import that first showed the case. Cases first seen in the
  same import have the same age, so after one import the list is in score order, not case-number order.
  **See all cases in the queue** opens the full list.

How the month compares with earlier ones is on Insights, not here.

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
- Tick cases or whole groups to set their status in one go, or to have the AI investigate them. **AI proposals** lists
  the cases whose proposal waits for you: see [Several cases at once](#docs/ai-investigation/several-cases-at-once).
- Click a case to open it: see [Investigate a case](#docs/case).
