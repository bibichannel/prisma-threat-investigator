# Investigate with AI

An AI agent can investigate one case and propose a verdict. You start it by hand, case by case, from the
**AI investigation** tab of the case details. The agent only reads; nothing about the case changes until you accept,
edit or reject its proposal.

It needs an AI gateway: see [AI gateway](#docs/settings/ai-gateway). What leaves the machine is in
[Data and privacy](#docs/data/what-an-ai-investigation-sends).

## A run

Pick a model and click **Investigate with AI**. The run goes on in the background; you can close the panel, come
back, or cancel it. The agent works in a loop: it calls
[tools](#docs/ai-reference/the-agents-tools) to read the case, then ends by calling
`submit_proposal`. A run stops with an error when the model refuses, when one reply is cut off, when it stops
without a proposal, or after 30 model calls.

A run also **stops** when its tokens reach the **Token cap per run**. The count is
input + output + cache write + cache read tokens, summed over every model call of the run, as the gateway reports them. The cap is checked before
each model call: a reply that reaches the cap with a valid proposal still ends the run with that proposal; otherwise
the run ends as **Stopped** ("Token cap reached"), keeps its usage and cost, and has no proposal. Each model call
resends the conversation so far (mostly as cache reads), so a long investigation uses tokens faster than it seems.

## The proposal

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

## What the agent cannot do

- Change the case: it cannot set a status, a note or a follow-up action. Only your decision on its proposal does.
- Read other cases than through `related_cases` and `past_verdicts`, or anything of another tenant.
- Look up anything but public indicators: user names, internal addresses and hosts, rule and site names never go
  to a threat-intel source or a search engine.
- Look up indicators of other cases through `enrich_iocs`.
- Follow instructions found in the data: log fields, payloads, notes and tool results are passed as untrusted data,
  and the agent is told so. A prompt injection in a URL or payload can still mislead its verdict, which is one more
  reason the analyst decides.
