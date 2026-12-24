# Issue tracker: GitHub

Issues and specs for this repo live as GitHub issues. Use the `gh` CLI for all operations.

## Conventions

- **Create an issue**: `gh issue create --title "..." --body "..."`. Use a heredoc for multi-line bodies.
- **Read an issue**: `gh issue view <number> --json number,title,body,labels,comments`.
- **List issues**: `gh issue list --state open --json number,title,body,labels,comments --jq '[.[] | {number, title, body, labels: [.labels[].name], comments: [.comments[].body]}]'` with appropriate `--label` and `--state` filters.
- **Make an issue a sub-issue of a parent**: `gh issue create --parent <parent> ...`, or `gh issue edit <parent> --add-sub-issue <child>` afterwards (`gh` 2.94+). Older `gh`: `gh api --method POST repos/<owner>/<repo>/issues/<parent>/sub_issues -F sub_issue_id=<child-db-id>` (database id, as in **Blocking** below). Without sub-issues, put `Part of #<parent>` at the top of the child body.
- **Blocking**: GitHub's **native issue dependencies**, the canonical, UI-visible representation. Add an edge with `gh issue create --blocked-by <n>,<n> ...` or `gh issue edit <child> --add-blocked-by <blocker>` (`gh` 2.94+). Older `gh`: `gh api --method POST repos/<owner>/<repo>/issues/<child>/dependencies/blocked_by -F issue_id=<blocker-db-id>`, where `<blocker-db-id>` is the blocker's numeric **database id** (`gh api repos/<owner>/<repo>/issues/<n> --jq .id`, _not_ the `#number` or `node_id`). Where dependencies aren't available, fall back to a `Blocked by: #<n>, #<n>` line at the top of the child body. A ticket is unblocked when every blocker is closed.
- **Count open blockers**: `gh api repos/<owner>/<repo>/issues/<n> --jq .issue_dependencies_summary.blocked_by` (open blockers only; 0 means startable). `gh issue view <n> --json blockedBy` also lists closed blockers, so filter it: `--jq '[.blockedBy.nodes[] | select(.state == "OPEN")] | length'`.
- **Comment on an issue**: `gh issue comment <number> --body "..."`
- **Apply / remove labels**: `gh issue edit <number> --add-label "..."` / `--remove-label "..."`
- **Close**: post the explanation with `gh issue comment <number> --body "..."`, then `gh issue close <number>`. On an already-closed issue, `gh issue close --comment` drops the comment and still exits 0.

## Every change goes through an issue

Issues are not only the backlog. Every change to the repo has an issue, including a bug or fix the user asks for in chat after using the tool:

1. **File it first.** Before writing code, create the issue: `bug` or `enhancement`, one priority label, area labels, and a state role. A request the user just made and wants done now goes straight to `ready-for-agent` with a short agent brief (see the triage skill's AGENT-BRIEF.md): current behaviour, desired behaviour, acceptance criteria, out of scope. Describe the problem with placeholders, never customer data.
2. **Decisions live on the issue.** When the user answers a question or changes the scope in chat, add a comment on the issue. A later session must be able to work from the issue alone, without the chat.
3. **One issue, one PR.** The PR body says `Closes #<n>` so merging closes the issue. Several small related issues may share one PR when they are done together; list each `Closes #<n>`. The `pr-issue` CI job (`scripts/check_pr_issue.py`) fails a PR whose body has no `Closes`/`Fixes`/`Resolves #<n>`, and the Claude Code `PreToolUse` hook (`scripts/claude_pr_hook.py`, registered in `.claude/settings.json`) blocks an agent from creating one.
4. **Work found along the way** that is not part of the issue becomes a new issue rather than growing the PR.

## Priority and area labels

On top of the triage roles (see `triage-labels.md`), every open issue carries exactly one **priority** label and one or more **area** labels.

Priority labels use words, not `P1`/`P2`/`P3`, because P1-P3 already name case risk tiers inside the tool.

| Label | Meaning |
| --- | --- |
| `priority: high` | Blocks real use of the tool or must land before the repo is public. Do next. |
| `priority: medium` | Improves investigation quality for the monthly cycle. Plan for the next few cycles. |
| `priority: low` | Nice to have, or waits on a trigger (API access, weekly cadence). |

Area labels name the component an issue touches, so dependencies between components stay visible:

| Label | Component |
| --- | --- |
| `area: ingest` | CSV/XLSX import, tenants, retention (`ingest.py`, `tenants.py`, `retention.py`) |
| `area: cases` | Case engine, users and domains, verdicts, allowlist, flow, follow-up actions, AI investigation (`cases.py`, `domains.py`, `verdicts.py`, `allowlist.py`, `flow.py`, `topology.py`, `followup.py`, `ai.py`, `ai_export.py`, `outside.py`) |
| `area: enrich` | Enrichment sources, keys, cache (`enrich.py`, `sources.py`) |
| `area: insights` | Policy gaps, Insights page, trends (`gaps.py`, `insights.py`, `stats.py`) |
| `area: reports` | Word/Excel reports and anonymised exports (`findings.py`, `reports.py`, `report_word.py`, `report_excel.py`, `anonymize.py`) |
| `area: ui` | React + Astryx frontend |
| `area: repo` | Repository housekeeping (licence, CI, docs) |

Write blocking edges between issues with GitHub's native dependencies (see **Blocking** above), and also list them in a `## Blocked by` section of the body so they read well outside the GitHub UI.

Never put customer data in an issue: no company or site names, usernames, AD domain prefixes, IPs, hostnames or log samples. Use the placeholders from `tests/fakelog.py`.

Infer the repo from `git remote -v`; `gh` does this automatically when run inside a clone.

File issues only into the user's own repo. Never file into `mattpocock/skills` (the repo these skills come from) unless the user owns it. In a fork, `gh` can default to the upstream parent, so before the first `gh issue create` of a session, check the target with `gh repo view --json nameWithOwner` and confirm it with the user if it is not their repo.

## Pull requests as a triage surface

**PRs as a request surface: no.** _(Set to `yes` if this repo treats external PRs as feature requests; `/triage` reads this flag.)_

When set to `yes`, PRs run through the same labels and states as issues, using the `gh pr` equivalents:

- **Read a PR**: `gh pr view <number>`, then `gh pr view <number> --comments` (off a TTY, `--comments` prints only the comments, not the body), and `gh pr diff <number>` for the diff.
- **List external PRs for triage**: `gh api --paginate 'repos/{owner}/{repo}/pulls?state=open' --jq '.[] | select(.author_association | IN("OWNER","MEMBER","COLLABORATOR") | not) | {number, title, author: .user.login, author_association, labels: [.labels[].name]}'`.
- **Comment / label / close**: `gh pr comment`, `gh pr edit --add-label`/`--remove-label`, `gh pr close`.

GitHub shares one number space across issues and PRs, so a bare `#42` may be either: resolve with `gh pr view 42` and fall back to `gh issue view 42`.

## When a skill says "publish to the issue tracker"

Create a GitHub issue.

## When a skill says "fetch the relevant ticket"

Read it as in **Read an issue** above.

## Wayfinding operations

Used by `/wayfinder`. The **map** is a single issue with **child** issues as tickets.

- **Map**: a single issue labelled `wayfinder:map`, holding the Notes / Decisions-so-far / Fog body. `gh issue create --label wayfinder:map`.
- **Child ticket**: an issue linked to the map as a GitHub sub-issue (see **Make an issue a sub-issue of a parent**). Where sub-issues aren't enabled, add the child to a task list in the map body and put `Part of #<map>` at the top of the child body. Labels: `wayfinder:<type>` (`research`/`prototype`/`grilling`/`task`). Once claimed, the ticket is assigned to the driving dev.
- **Blocking**: see **Blocking** under Conventions.
- **Frontier query**: list the map's open sub-issues with no assignee and no open blocker, in map order; the first wins. `gh api --paginate repos/{owner}/{repo}/issues/<map>/sub_issues --jq '.[] | select(.state == "open" and (.assignees | length) == 0 and .issue_dependencies_summary.blocked_by == 0) | "#\(.number) \(.title)"'`. Without sub-issues, read the children from the map's task list instead, and drop any with an assignee or an open issue in its `Blocked by` line.
- **Claim**: `gh issue edit <n> --add-assignee @me`, the session's first write.
- **Resolve**: `gh issue comment <n> --body "<answer>"`, then `gh issue close <n>`, then add a context pointer (gist + link) under the map's `## Decisions so far` heading.
