# Domain Docs

How the engineering skills should consume this repo's domain documentation when exploring the codebase.

## Before exploring, read these

- **`backend/pti/docs/44-glossary.md`**: the project glossary. It is also the in-app Help page "Glossary" (Help → How it works), so it is written for analysts, not only for agents.
- **`docs/adr/`** at the repo root: read ADRs that touch the area you're about to work in.

This repo is single-context and has **no root `GLOSSARY.md` or `GLOSSARY-MAP.md`**. Don't create them: one glossary only.

`docs/adr/` doesn't exist yet. If it is missing, **proceed silently**; don't suggest creating it upfront. The `/domain-modeling` skill (reached via `/grill-with-docs` and `/improve-codebase-architecture`) creates it lazily when a hard-to-reverse decision is actually resolved.

## Adding a term

When `/domain-modeling` (or any skill) resolves a new shared domain term, add a row to the `| Term | Meaning |` table in `backend/pti/docs/44-glossary.md` instead of writing a `GLOSSARY.md`. Keep the existing style: bold term, one or two plain sentences, no customer data. Add terms only when they are shared and new, never just to tick a step.

The Guide sheet of the Excel report (`GLOSSARY` in `backend/pti/report_excel.py`) is a separate, shorter customer-facing list. Update it only when the term matters to the report's reader.

## File structure

```
/
├── backend/pti/docs/44-glossary.md   ← the glossary (also served in the app)
└── docs/adr/                         ← decisions, created lazily
    └── 0001-<decision>.md
```

## Use the glossary's vocabulary

When your output names a domain concept (in an issue title, a refactor proposal, a hypothesis, a test name), use the term as defined in the glossary (`backend/pti/docs/44-glossary.md`). Don't drift to synonyms the glossary explicitly avoids.

If the concept you need isn't in the glossary yet, that's a signal: either you're inventing language the project doesn't use (reconsider) or there's a real gap (note it for `/domain-modeling`).

## Flag ADR conflicts

If your output contradicts an existing ADR, surface it explicitly rather than silently overriding:

> _Contradicts ADR-0007 (event-sourced orders), but worth reopening because…_
