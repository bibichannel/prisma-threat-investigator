# Insights and reports

How the month compares with the ones before it, and the report you send the customer.

## Insights

*For the analyst: how does this month compare?* The chosen month against the months before it. Pick the month, how many
months to compare (3, 6 or 12) and optionally a Prisma Access location; every figure follows all three. The figures
are worked out from the raw logs, so it covers only the logs still kept: 92 days unless Settings says longer (see [Retention](#docs/data/retention)).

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
