"""Export of AI runs and the analyst's decisions as a pseudonymized JSON Lines file (issue #53).

The analyst runs the tool inside the company network and takes this file out to study the agent's accuracy
elsewhere, so nothing in it may name a user, an internal address or host, a rule, a site, the tenant or the analyst.
What the model was sent (tool inputs, the proposal) is exported as it was sent: already aliased. What was written
with real values is pseudonymized with the same secret and what the run's pseudonymizer learned, so a value has the
alias the model saw: the run stores what it learned (`ai_runs.learned`, real values, never exported) and the decision
as pseudonymized when it was recorded (`ai_runs.decision_sent`), so the export does not depend on logs that
retention purged since or on a case merged away. The case summary and error texts are pseudonymized at export time.
Runs from before those columns learn from the case and its logs as they are now, which may miss values.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Iterator

from . import ai
from .anonymize import Pseudonymizer

EXPORT_VERSION = 1

ABOUT = {
    "format": "JSON Lines: this summary first, then one record per AI run (record = 'run'), oldest first.",
    "pseudonymized": "User names (user-xxxxxx), internal addresses (net-xxxxxx.h-xxxxxx: same net- part, same "
                     "subnet), internal hosts (host-xxxxxx.internal), firewall rules (rule-xxxxxx), sites "
                     "(site-xxxxxx), the tenant (customer-xxxxxx, 'customer' in free text) and analysts "
                     "(analyst-xxxxxx) are aliases. The same value has the same alias in every export made with "
                     "the same secret, and the alias the model saw in the run. Public indicators (internet IPs, "
                     "external domains, URLs, hashes) and threat names are real.",
    "proposal": "As sent by the model, with aliases. verdict: tp_resolved, benign, false_positive or risk_accepted.",
    "decision": "The analyst's decision: accepted, edited (edits: field -> from/to) or rejected (reason); null when "
                "undecided. Rates are shares of the runs that ended with a proposal.",
    "case": "The case as it is at export time (tier, score, counts may have changed since the run).",
    "search": "Gateway web search requests (issue #72): the search model, its tokens and cost. Already counted in "
              "usage, tokens and cost_usd; null when the run made none.",
    "times": "UTC.",
}

CASE_FIELDS = ("category", "threat", "inbound", "tier", "score", "reason", "log_count", "days", "top_severity",
               "actions", "first_ts", "last_ts", "mitre", "mitre_name", "status")


def _iso(v):
    return v.isoformat() if isinstance(v, datetime) else v


class _Aliases:
    """One pseudonymizer per run, taught what the run learned when it ran (stored on the run, so it does not depend
    on logs that retention purged since or on a case that was merged away), what the case teaches now, and every
    analyst account in the export. Runs from before the run stored what it learned only have the case as it is now."""

    def __init__(self, con, analysts: set[str]):
        self.con, self.analysts = con, analysts
        self._cases: dict[str, tuple[dict | None, str | None, list]] = {}

    def _case(self, case_id: str) -> tuple[dict | None, str | None, list]:
        if case_id not in self._cases:
            row = self.con.execute("SELECT case_key FROM cases WHERE id = ?", [case_id]).fetchone()
            if row:
                tenant = json.loads(row[0])[0]
                p = Pseudonymizer(self.con, tenant)
                case = ai.CaseTools(self.con, case_id, p).case  # the run's learning step
                self._cases[case_id] = (case, tenant, p.taught)
            else:
                self._cases[case_id] = (None, None, [])
        return self._cases[case_id]

    def of(self, case_id: str, learned: list | None) -> tuple[Pseudonymizer, dict | None, str | None]:
        case, tenant, from_case = self._case(case_id)
        p = Pseudonymizer(self.con)
        p.teach(learned)
        p.teach(from_case)
        for name in sorted(self.analysts):
            p.named("analyst", name)
        tenant = next((v for k, v in learned or [] if k == "tenant"), tenant)
        return p, case, tenant


def _case(p: Pseudonymizer, case: dict | None) -> dict | None:
    if case is None:
        return None
    out = {"entity": p.entity(case["entity"])}
    for k in CASE_FIELDS:
        v = case.get(k)
        out[k] = p.text(v) if isinstance(v, str) else _iso(v)
    return out


def _run(p: Pseudonymizer, case: dict | None, tenant: str | None, run: dict, sent: dict | None) -> dict:
    d = run["decision"]
    # the decision as pseudonymized when it was recorded; else (older runs) now
    sent = sent or (d and {"reason": p.text(d["reason"]), "edits": p.deep(d["edits"]), "applied": p.deep(d["applied"])})
    usage = run["usage"]
    return {
        "record": "run", "run_id": run["id"], "case_id": run["case_id"],
        "tenant": p.named("customer", tenant), "model": run["model"], "status": run["status"],
        "error": p.text(run["error"]), "started_at": run["started_at"], "finished_at": run["finished_at"],
        "duration_s": run["duration_s"], "started_by": p.named("analyst", run["started_by"]),
        "usage": usage, "tokens": sum(usage.values()), "price_per_mtok": run["price"], "cost_usd": run["cost"],
        "case": _case(p, case),
        # whether web search ran, and why not (a gateway that refused it); warnings can quote an internal value
        "web_searches": run["web_searches"], "warnings": [p.text(w) for w in run["warnings"]],
        # the gateway web search requests' model, tokens and cost, already counted in usage and cost_usd
        "search": run["search"],
        # inputs and the proposal are what the model sent: already aliased, never the restored real values
        "tool_calls": [{"name": t["name"], "input": t.get("input"), "ms": t.get("ms"), "is_error": t.get("is_error"),
                        "summary": t.get("summary"),
                        **({"results": t["results"]} if t.get("results") else {})} for t in run["tool_calls"]],
        "proposal": run["proposal_sent"],
        "decision": d and {"kind": d["kind"], "at": d["at"], "by": p.named("analyst", d["by"]),
                           "reason": sent["reason"], "edits": sent["edits"], "applied": sent["applied"]},
    }


def export_lines(con, now: datetime, month: str | None = None, model: str | None = None) -> Iterator[str]:
    """The export file, line by line. `month` is YYYY-MM in local time (None: every month); raises
    ai.InvalidSetting for a bad month."""
    # a run of a batch that waits or never started is no run yet
    where, params, start, end = ["started_at IS NOT NULL"], [], None, None
    if month:
        start, end = ai.month_range(month)
        where.append("started_at >= ? AND started_at < ?"); params += [start, end]
    if model:
        where.append("model = ?"); params.append(model)
    rows = con.execute(f"SELECT {', '.join(ai.RUN_COLUMNS)} FROM ai_runs "
                       f"{'WHERE ' + ' AND '.join(where) if where else ''} ORDER BY id", params).fetchall()
    runs = [ai._run_dict(r) for r in rows]
    # stored with the run, never exported themselves: what it learned (real values), its decision as pseudonymized
    stored = {i: (json.loads(learned or "null"), json.loads(sent or "null")) for i, learned, sent in con.execute(
        f"SELECT id, learned, decision_sent FROM ai_runs {'WHERE ' + ' AND '.join(where) if where else ''}",
        params).fetchall()}
    analysts = {n for r in runs for n in (r["started_by"], r["decision"] and r["decision"]["by"]) if n}
    aliases = _Aliases(con, analysts)
    rates = ai.decision_rates(con, start, end, model)
    by_model: dict[str, dict] = {}
    for r in runs:
        m = by_model.setdefault(r["model"], {"model": r["model"], "runs": 0, "tokens": 0, "cost_usd": 0.0})
        m["runs"] += 1
        m["tokens"] += sum(r["usage"].values())
        m["cost_usd"] += r["cost"] or 0
    for m in by_model.values():
        m.update(rates.get(m["model"]) or ai.no_decisions())
    summary = {"record": "summary", "export_version": EXPORT_VERSION,
               "generated_at": ai.local_time(now).isoformat(timespec="seconds"),
               "filters": {"month": month, "model": model}, "runs": len(runs),
               "cost_usd": sum(m["cost_usd"] for m in by_model.values()),
               "by_model": sorted(by_model.values(), key=lambda m: (-m["cost_usd"], m["model"])), "about": ABOUT}
    yield json.dumps(summary, ensure_ascii=False) + "\n"
    for r in runs:
        learned, sent = stored.get(r["id"], (None, None))
        p, case, tenant = aliases.of(r["case_id"], learned)
        yield json.dumps(_run(p, case, tenant, r, sent), ensure_ascii=False, default=str) + "\n"


def filename(month: str | None, model: str | None) -> str:
    parts = ["ai-runs", month or "all"]
    if model:
        parts.append(re.sub(r"[^A-Za-z0-9._-]+", "_", model))
    return "-".join(parts) + ".jsonl"
