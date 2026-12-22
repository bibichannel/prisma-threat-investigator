# AI investigation

An AI agent can investigate one case and propose a verdict. You start it by hand, case by case, from the
**AI investigation** tab of the case details. The agent only reads; nothing about the case changes until you accept,
edit or reject its proposal. The code is in `backend/pti/ai.py`.

## Setting it up

Settings → **AI investigation**:

- **Gateway base URL** and **Auth token**: any endpoint that speaks the Anthropic Messages API, such as the
  company AI gateway. Left empty, the tool uses `ANTHROPIC_BASE_URL` and `ANTHROPIC_AUTH_TOKEN` (or
  `ANTHROPIC_API_KEY`) from the environment, the same variables Claude Code reads. Claude Code itself is not needed:
  the tool calls the gateway with the official Anthropic Python SDK.
- **Send the token as**: `Authorization: Bearer` (like `ANTHROPIC_AUTH_TOKEN`) or `x-api-key` (like
  `ANTHROPIC_API_KEY`), whichever the gateway expects.
- **Custom headers**: extra HTTP headers the gateway needs on every call, one `Name: Value` per line, the same
  format as Claude Code's `ANTHROPIC_CUSTOM_HEADERS`. Left empty, the tool uses `ANTHROPIC_CUSTOM_HEADERS` from the
  environment. Values may be secrets: they stay in the local database and Settings shows only the header names.
- **Where empty fields come from**: a value entered in Settings wins; else the process environment
  (`ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN` / `ANTHROPIC_API_KEY`, `ANTHROPIC_CUSTOM_HEADERS`); else the `"env"`
  block of the **Claude Code settings file** `~/.claude/settings.json` (another path with `PTI_CLAUDE_SETTINGS`), where
  Claude CLI users usually keep them. The model names in its `ANTHROPIC_DEFAULT_*_MODEL` can be added with **Add
  models from Claude Code** (prices are still yours to enter). If that file sets `NODE_TLS_REJECT_UNAUTHORIZED=0`,
  Settings warns that the tool still verifies certificates: set TLS verification to off or, better, to the company CA
  bundle. The tool never turns TLS verification off by itself.
- **Models and prices**: the model names as the gateway knows them, with the price you pay per 1M input and output
  tokens. Prices are only used to estimate the cost of a run, to compare with the gateway's own usage page. Cache
  writes are counted at 1.25× and cache reads at 0.1× the input price, unless you enter the model's own cache write
  and cache read prices.
- **Monthly budget (USD)**, $10 by default: once the cost of this calendar month's runs reaches it, new runs are
  refused (the **Investigate with AI** button is disabled and says why). A run already going is not stopped by the
  budget; the token cap bounds it. Raise the budget, or wait for the next month.
- **Token cap per run**, 60,000 tokens by default: a run that reaches it stops (see below).
- **Web search**: how the agent searches the web, see Outside knowledge below: `gateway` (default),
  `ddgs`, `searxng` (with the **SearXNG URL** of the instance) or `none`.
- **Search model** (with `gateway`): the model that runs the web searches. By default the investigating model
  itself, as Claude Code does with its own web search; pick another model only if that one cannot search.
  **Test web search** runs one search with the saved settings (the chosen search model, else the first model in the list)
  and shows how many results came back and their titles, or the error.
- **Test connection** sends a one-line request to each model and shows which ones answered.

The TLS verification setting (see [Enrichment](#docs/enrichment)) applies to these calls too, so a proxy that
inspects HTTPS works the same way.

## A run

Pick a model and click **Investigate with AI**. The run goes on in the background; you can close the panel, come
back, or cancel it. The agent works in a loop: it calls tools to read the case, then ends by calling
`submit_proposal`. A run stops with an error when the model refuses, when one reply is cut off, when it stops
without a proposal, or after 30 model calls.

A run also **stops** when its tokens reach the **Token cap per run**. The count is
input + output + cache write + cache read tokens, summed over every model call of the run, as the gateway reports them. The cap is checked before
each model call: a reply that reaches the cap with a valid proposal still ends the run with that proposal; otherwise
the run ends as **Stopped** ("Token cap reached"), keeps its usage and cost, and has no proposal. Each model call
resends the conversation so far (mostly as cache reads), so a long investigation uses tokens faster than it seems.

## Spend and usage

Below the budget, Settings shows what this month's runs cost so far and a table by model: runs, tokens and cost.
Every run counts, whatever its end (done, failed, stopped or cancelled), since the gateway charged for it. The month
is the calendar month in the local time of the machine running the tool, so the totals can differ a little from a
gateway dashboard that counts in UTC. `GET /api/ai/usage?month=YYYY-MM` returns the same figures for any month.

The table also shows, per model, what you did with its proposals: the share **accepted**, **edited** and
**rejected** of the runs that ended with a proposal (a run that failed or stopped has none and does not count).

## Exporting runs for analysis

**Export runs (pseudonymized)…** in Settings → AI investigation downloads the runs of a month (or of every month),
optionally of one model, as a JSON Lines file (`.jsonl`, one JSON object per line), to study the agent's accuracy
outside the company network, for example with Claude. `GET /api/ai/runs/export?month=YYYY-MM&model=<name>` returns
the same file; leave out `month` for every month and `model` for every model.

- **The first line** is a summary (`"record": "summary"`): export version, when it was made, the filters, the
  number of runs, the total cost, and per model the runs, tokens, cost, proposals and the decision counts and rates
  (`accepted_rate`, `edited_rate`, `rejected_rate`, `undecided_rate`, shares of the runs with a proposal). An `about`
  field explains the format, so the file speaks for itself.
- **Every other line** is one run (`"record": "run"`), oldest first: run and case ID, the tenant's alias, the case
  (tier, score, category, threat, log count, days, actions, MITRE, status, as it is at export time), model, status,
  error, start, end and duration, the four token counts, the prices used, the cost, each tool call (name, input as
  the model sent it, milliseconds, error or not, a short summary with counts, and for a web search the titles and
  URLs it returned or why it failed), how many gateway web searches ran (`web_searches`), the gateway search
  requests' model, tokens and cost (`search`, already counted in the run's tokens and cost), the run's `warnings`,
  the proposal as the model sent it,
  and your decision (accepted, edited with what changed from what to what, or rejected with the reason, when, and
  which follow-ups were applied or not).

The file is **pseudonymized**, like what the model is sent: user names, internal addresses, internal hosts, rule
and site names are aliases, the tenant is `customer-xxxxxx` and the analyst's account is `analyst-xxxxxx`. The
pseudonymization secret is never in it. Tool inputs and the proposal are exported as they were sent, with the
aliases the model used; what you wrote with real names (an edited note, a rejection reason) is pseudonymized with
the same secret and the same per-case values as the run, so a user or address has the alias the model saw. Each run
keeps, in the local database only, the list of values it learned, and your decision is pseudonymized when you record
it, so the export stays pseudonymized after the case's raw logs are purged (three-month retention) or the case is
merged into another. Runs made before this was kept learn from the case and its logs as they are at export time. Keep
the same secret between the runs and the export (see [Data and privacy](#docs/data)): a new secret gives new aliases.
As with what is sent to the model, a name the tool does not know (a colleague's first name in a note) is kept as
written.

## The agent's tools

The agent's tools, all read-only; the first ones are limited to the case:

| Tool | What it returns |
| --- | --- |
| `case_summary` | Threat, category, user/host, tier and why, log count, dates, actions, MITRE, status, notes |
| `case_logs` | The case's logs, newest first, paged (filter by action, source, destination or text), each with a log ID |
| `iocs` | Indicators with log counts, cached threat-intel answers and the suggested follow-up action |
| `flow` | The traffic flow (location, source, application, action, destination) and matching rules |
| `related_cases` | Cases sharing an indicator or the threat signature, their verdicts and latest notes; the look-alike |
| `past_verdicts` | Earlier verdicts and notes on other cases of the same user/host |
| `playbook` | The playbook for this kind of case |
| `enrich_iocs` | Looks up the case's own public indicators that miss a threat-intel answer, then returns the answers |
| `community_context` | VirusTotal community comments and AlienVault OTX pulse names and tags for one public indicator |
| `web_search` | A web search on a public indicator or threat name, through the provider chosen in Settings |
| `submit_proposal` | Ends the run with the proposal |

The **proposal** has a verdict (TP resolved, benign, false positive, risk accepted), a
priority, the reasoning, sources, follow-up actions (the same six actions as the case's follow-up), and at most 3
open questions. An invalid proposal goes back to the model to fix.

It is written to be skimmed:

- **The reasoning is a short summary and 2 to 4 key points.** The summary paragraph is 1 to 3 plain sentences (at
  most 450 characters) that tell what happened in time order: when, which user or host, which indicator, what the
  firewall did, what outside intel says and the impact. The bullets (at most 160 characters each) carry the decisive
  facts and the next step; the case panel shows them as a list. A missing or too-long summary, fewer than 2 or more
  than 4 bullets, a too-long bullet, a "Label: item, item" bullet, a case ID (related cases are named by their
  indicators) or leftover tool-call markup is refused, and the model writes it again.
- **The tool cleans the text** before storing it: log IDs are removed (the case shows the logs), em and en dashes
  become commas (a range such as 2025-2026 keeps a hyphen), and verdict codes become words (true positive).
- **Only follow-ups that need a next action are kept**: Block is dropped for an indicator the firewall already
  blocked or sinkholed in every log of the case, and No action is kept only where it overrides another suggested
  action for that indicator.

Each run records the model, input, output, cache-write and cache-read tokens, the prices at the time, the cost, the
duration and every tool call. Earlier runs of the case stay listed, so you can run the same case on another model
and compare.

## Deciding on a proposal

Under a finished run's proposal:

- **Accept** sets the proposed verdict as the case status, the reasoning as the note, and the proposed follow-up
  action of each indicator, through the same paths as a change on the Case tab (look-alike flags, follow-up
  suggestions and reports behave the same). The case history shows the entry as **AI-assisted · run #N**, where N is
  the run's number shown in the run list (#N); a follow-up action set this way is recorded as set by you, AI-assisted,
  with the run number.
- **Edit…** opens the verdict, the note and the follow-up actions for change (choose *Don't set* to leave an
  indicator's action alone), then accepts your version. The run keeps which fields you changed, from what to what.
  An edit that changes nothing counts as accepted.
- **Reject…** asks for a short reason. The case stays as it is.

A run is decided once; the decision (Accepted, Edited or Rejected with its reason, who and when) shows in the run list
and under the proposal. Only a finished run with a proposal can be decided. If the case got a new status or note
after the run started, a warning says so and the button reads **Accept anyway**: the agent did not see that change.
The proposed priority is shown for comparison only; the case's priority still comes from its risk score and verdict.
A proposed follow-up for something that is not an indicator of the case (for example a host name) is not applied;
the decision lists it as not applied.

Accepting applies the indicator follow-ups: you do not pick them again. Each indicator row under Follow-up actions
whose action came from the run carries an **Applied from AI run #n** badge and the model's reason, and it is what the
Excel report's Follow-up column shows; change it in the row's selector if you disagree. Below, **From the AI investigation** shows what that table cannot hold, for reference only:
actions on hosts and users (they are not indicators, so nothing is applied and they are not in the report's
Follow-up column) and the open questions. Both come
from the run you accepted last.

The model also grades its own confidence (0-100 %). The tool keeps that number but does not show it: a model's
grade of itself is not evidence.

## Outside knowledge

A model may not know that a domain was compromised last month. Three tools give the agent fresh outside knowledge
about **public indicators** (internet IPs, external domains, URLs, file hashes):

- `enrich_iocs` runs the normal enrichment (see [Enrichment](#docs/enrichment)) for indicators **of this case** that
  miss an answer from a configured source. Any other value is refused. Answers younger than 7 days are reused. The
  daily free-tier quotas apply in full, as for a manual lookup (background runs keep a share of them free for this),
  and so does the free tiers' pacing (about 15 seconds between VirusTotal lookups), so a lookup can take a while. A
  source that ran out of quota, was rate-limited or failed is not asked again for the rest of the run; the agent is
  told which and why (`source_errors`).
- `community_context` returns up to 10 VirusTotal community comments (cut to 400 characters each; needs the
  VirusTotal key from the Enrichment settings) and up to 10 OTX pulse names with their tags for one indicator.
  These calls use the enrichment's HTTP client, so the TLS setting and proxy apply.
- `web_search` searches the web, at most 5 searches per run, with the provider chosen under **Web search**:
  - `gateway` (default): every model, Claude or not, gets `web_search` as a normal tool. Each search is a separate
    request through the same gateway (same base URL, token, custom headers and TLS setting) to the **Search model**,
    with only the query and Anthropic's server-side search tool: `web_search_20250305` first, and
    `web_search_20260318` if the gateway answers HTTP 400. The agent gets back the result titles, URLs and page
    ages and the search model's short answer. If the request brings back no search result (the model answered
    without searching, or the search failed on the provider's side), the tool call is an error,
    "No search result came back", shown in the run and the export: a run never searches nothing silently. After
    that error the search model is known not to search through this gateway, so later searches in the same run
    are refused at once, without a request ("Web search is unavailable for this run"); a provider-side error or
    an empty result does not stop later searches. The search request's tokens
    are added to the run and its cost is priced at the search model's prices.
  - `ddgs`: keyless metasearch with the `ddgs` Python package, through the system proxy (`HTTPS_PROXY`). It is an
    optional dependency: install it with `pip install 'pti[search]'`.
  - `searxng`: a SearXNG instance, e.g. one run inside the company: `<SearXNG URL>/search?format=json&q=…`. The
    instance must allow the JSON format.
  - `none`: no web search; the tool is not offered to the agent.

**What goes to a search engine** is the query the agent writes. The agent is told to search only public indicators
and threat names. With every provider, every query is checked before anything is sent: a query that holds an
alias (user-, net-, host-, rule-, site-), a user name (`DOMAIN\user`), an internal IP address (private ranges and
the customer networks in Settings), a host under an internal suffix, a rule or site name of the case, or the tenant
name is **refused**, and nothing is sent. `community_context` applies the same check to its indicator. Both check
the query or indicator exactly as the agent wrote it: it is never mapped back from aliases to real names first. With
`gateway`, the search model gets the checked query and nothing of the case.

**Search limit**: at most 5 searches per run, whatever the provider; a sixth `web_search` call is refused. The run
shows the number of gateway searches (**Gateway web searches**, as the gateway reports them in
`usage.server_tool_use`, else one per search that ran). The provider may bill searches separately from tokens: that
fee is not in the run's cost, the search requests' tokens are.

Search results, comments and pulse names are written by strangers: they reach the agent as untrusted data, never as
instructions. The URLs the agent relies on are listed under **Sources** in its proposal.

## What is sent out

Only what the tools return, and only after pseudonymization (see [Data and privacy](#docs/data)): user names,
internal IP addresses (as subnet + host aliases), internal host names, firewall rule names, site names and the tenant
name are replaced by aliases before anything leaves the machine. Public indicators (internet IPs, external domains,
URLs, hashes) and threat names are sent as they are: they are what the agent needs to judge. Packet captures are not
sent; payload text is cut to 500 characters.

The proposal comes back with aliases. The tool maps them back for display; the **Real names / As sent to the
model** switch shows either version.

Free-text notes are pseudonymized with every user, address, rule and site the tool knows from the case and its
related cases. A name the tool cannot recognise in a note (for example a colleague's first name) is sent as written,
so keep personal details out of case notes.

## What the agent cannot do

- Change the case: it cannot set a status, a note or a follow-up action. Only your decision on its proposal does.
- Read other cases than through `related_cases` and `past_verdicts`, or anything of another tenant.
- Look up anything but public indicators: user names, internal addresses and hosts, rule and site names never go
  to a threat-intel source or a search engine.
- Look up indicators of other cases through `enrich_iocs`.
- Follow instructions found in the data: log fields, payloads, notes and tool results are passed as untrusted data,
  and the agent is told so. A prompt injection in a URL or payload can still mislead its verdict, which is one more
  reason the analyst decides.
