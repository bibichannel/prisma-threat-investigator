# Import and settings

How logs get in, and what every card on the Settings page does.

## Import logs

Upload a CSV or XLSX export from Strata Logging Service for one tenant. See
[The monthly workflow](#docs/workflow) for what happens on import. The import list shows rows added, duplicates
skipped and rows older than the logs kept for the tenant.

## Settings

- **AI investigation**: the AI gateway, its token and headers, the models with their prices, the monthly budget and the
  token cap per run, how the agent searches the web, this month's spend, and the export of runs. See
  [AI gateway](#docs/settings/ai-gateway) and [Spend and usage](#docs/ai-reference/spend-and-usage).
- **API keys** for the threat-intel sources (stored in the local database, never shown again). They can also be set as
  environment variables: see [Sources](#docs/enrichment/sources).
- **Sources**: which threat-intel sources are active and which still need a key, with a link to sign up.
- **Privacy and automation**:
  - *Internal domain suffixes*: the customer's AD and intranet domains. Indicators under them are never sent out.
  - *Customer IP ranges*: the customer's own public ranges. Never sent out, and anonymised in exports. Fill this in
    before sharing anonymised files.
  - *Enrich P1/P2 IOCs automatically after each import*.
- **Raw log retention**: how long each tenant's raw logs are kept: 3 (default), 6, 12 or 24 months, or everything. A
  shorter period says how many logs it deletes before you save. See [Retention](#docs/data/retention).
- **Pseudonymization secret**: the key behind every alias in anonymised exports, shown in plain text. Copy it to get the
  same aliases on another installation, generate a new one, or set your own (at least 8 characters). Changing it
  changes every alias from then on. See
  [Pseudonymization secret](#docs/data/pseudonymization-secret).
- **TLS verification**: how lookups check certificates (system trust store, a custom CA bundle, or off as a
  temporary workaround behind a TLS-inspecting proxy). It applies to the AI gateway too. See
  [TLS verification](#docs/settings/tls-verification).
- **Background run**: progress and errors of the automatic enrichment, and a button to start it now.
- **Allowlist** rules of the tenant, with the option to remove them. See [Allowlist](#docs/closing/allowlist).

## Light and dark

The three buttons at the bottom of the side menu set the appearance of the tool: **System** (default) follows the light
or dark setting of the computer, **Light** and **Dark** keep one. The choice is saved in this browser, not in the
database, so another browser or computer has its own.

## AI gateway

What to fill in on the **AI investigation** card:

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
- **Token cap per run**, 60,000 tokens by default: a run that reaches it stops (see [A run](#docs/ai-investigation/a-run)).
- **Web search**: how the agent searches the web, see [Outside knowledge](#docs/ai-reference/outside-knowledge): `gateway` (default),
  `ddgs`, `searxng` (with the **SearXNG URL** of the instance) or `none`.
- **Search model** (with `gateway`): the model that runs the web searches. By default the investigating model
  itself, as Claude Code does with its own web search; pick another model only if that one cannot search.
  **Test web search** runs one search with the saved settings (the chosen search model, else the first model in the list)
  and shows how many results came back and their titles, or the error.
- **Test connection** sends a one-line request to each model and shows which ones answered.

The [TLS verification](#docs/settings/tls-verification) setting applies to these calls too, so a proxy that
inspects HTTPS works the same way.

## TLS verification

On a network that inspects HTTPS, a proxy re-signs every site with the company's own root CA. Lookups then fail
with a certificate error unless the tool trusts that CA. The **TLS verification** setting in Settings chooses how
certificates are checked:

| Mode | Value | When to use |
| --- | --- | --- |
| System trust store | `system` | Default. Uses the operating system's trust store, where IT usually already installed the company CA. |
| Custom CA bundle | `ca_bundle` | The company CA is not in the system store. Point the tool to a PEM file that holds it. |
| Off | `off` | Temporary workaround only. Answers can be read or changed by anyone on the network path. |

The environment variables `PTI_TLS_VERIFY` (`system`, `ca_bundle` or `off`) and `PTI_CA_BUNDLE` (path of a PEM
file; setting it alone selects `ca_bundle`) win over the setting. A CA bundle path that does not exist or is not a
PEM file is refused when saved; one given by environment variable falls back to the system trust store and Settings
shows why. Changing the setting takes effect at once, without restarting the tool.

When verification is off, Settings and the background run status show a warning, and the status keeps a list of
the runs that went unverified. When a lookup fails on a certificate, the source's error says to change this
setting instead of showing the raw SSL message.
