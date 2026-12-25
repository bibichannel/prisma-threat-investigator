# AI reference

The details behind [Investigate with AI](#docs/ai-investigation): what the agent can call, how it searches the web, how
spend is counted, and the format of the export. The code is in `backend/pti/ai.py`, `outside.py` and `ai_export.py`.

## The agent's tools

The agent's tools, all read-only; the first ones are limited to the case:

| Tool | What it returns |
| --- | --- |
| `case_summary` | Threat, category, user/host, tier and why, log count, dates, actions, MITRE, status, notes |
| `case_logs` | The case's logs, newest first, paged (filter by action, source, destination or text), each with a log ID |
| `iocs` | Indicators with log counts, cached threat-intel answers and the suggested follow-up action |
| `flow` | The traffic flow (location, source, application, action, destination) and matching rules |
| `related_cases` | Up to 20 cases sharing an indicator or the threat signature, most shared first, their verdicts and latest notes; the look-alike |
| `past_verdicts` | Earlier verdicts and notes on other cases of the same user/host |
| `playbook` | The playbook for this kind of case |
| `enrich_iocs` | Looks up the case's own public indicators that miss a threat-intel answer, then returns the answers |
| `community_context` | VirusTotal community comments and AlienVault OTX pulse names and tags for one public indicator |
| `web_search` | A web search on a public indicator or threat name, through the provider chosen in Settings |
| `submit_proposal` | Ends the run with the proposal |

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

**Search limit**: at most 5 searches per run, whatever the provider; a sixth `web_search` call is refused. The run
shows the number of gateway searches (**Gateway web searches**, as the gateway reports them in
`usage.server_tool_use`, else one per search that ran). The provider may bill searches separately from tokens: that
fee is not in the run's cost, the search requests' tokens are.

Search results, comments and pulse names are written by strangers: they reach the agent as untrusted data, never as
instructions. The URLs the agent relies on are listed under **Sources** in its proposal.

Every query is checked before it is sent: see
[What an AI investigation sends](#docs/data/what-an-ai-investigation-sends).

## Spend and usage

Settings → AI investigation shows, below the budget, what this month's runs cost so far and a table by model: runs, tokens and cost.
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
it, so the export stays pseudonymized after the case's raw logs are purged (log retention) or the case is
merged into another. Runs made before this was kept learn from the case and its logs as they are at export time. Keep
the same secret between the runs and the export (see
[Pseudonymization secret](#docs/data/pseudonymization-secret)): a new secret gives new aliases.
As with what is sent to the model, a name the tool does not know (a colleague's first name in a note) is kept as
written.
