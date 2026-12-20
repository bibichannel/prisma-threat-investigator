"""Follow-up actions: one short action per indicator of a case, for the customer to filter and group on.

The tool suggests the action from the case verdict, what the firewall did to the indicator's traffic and the
direction; the analyst can override it per indicator. Blocking is only suggested when the traffic was let through:
an indicator that was already sinkholed or blocked gains nothing from a deny rule, the follow-up is on the host.

A "Block" given in an earlier month is checked against later logs: if the indicator is still let through after
the block was recommended, the row carries `still_allowed` (the block was not applied, or not where it matters).
"""
from __future__ import annotations

import json
import re
from datetime import datetime


# Strongest first: a case shows the strongest action of its indicators, and reports sort by it.
ACTIONS = ("Block", "Clean host", "Investigate", "Further review", "Tune policy", "No action")
ALLOWED = ("alert", "allow")
POLICY_CATEGORIES = {"dns-proxy"}  # fixed by a policy change (gap G2), not indicator by indicator
CLOSED_NOT_THREAT = {"false_positive": "Closed as false positive.", "benign": "Closed as benign.",
                     "risk_accepted": "Risk accepted by the customer."}

class InvalidAction(ValueError):
    pass


def strongest(actions) -> str | None:
    found = [a for a in actions if a in ACTIONS]
    return min(found, key=ACTIONS.index) if found else None


def suggest(*, status: str | None, category: str, inbound: bool, kind: str | None, allowed: int,
            malicious: bool = False) -> tuple[str, str]:
    """Suggested action and the reason for it. `allowed` counts the logs the firewall let through (alert/allow)."""
    if status in CLOSED_NOT_THREAT:
        return "No action", CLOSED_NOT_THREAT[status]
    if category in POLICY_CATEGORIES:
        return "Tune policy", "Proxy/VPN avoidance: block the category and App-IDs in the policy, not one indicator."
    if status == "tp_resolved":
        if allowed and kind != "hash":
            return "Block", f"Confirmed threat that the firewall let through ({allowed:,} logs alert/allow)."
        if inbound:
            return "No action", "Inbound attack already blocked by the firewall."
        return "Clean host", ("The firewall already blocked or sinkholed this; the host that reached out may be "
                              "infected: scan and clean it.")
    if allowed:
        lead = "Flagged malicious by threat intel and" if malicious else "Reached its target:"
        return "Investigate", (f"{lead} {allowed:,} logs alert/allow. Confirm with the user or application owner; "
                               f"a true positive verdict turns this into Block.")
    return "Further review", "Blocked by the firewall; the verdict is still open."


def case_action(case: dict) -> str:
    """Case-level suggestion from the case fields alone (no indicator lookups), for lists."""
    allowed = sum(1 for a in case.get("actions") or [] if a in ALLOWED)
    return suggest(status=case.get("status"), category=case["category"], inbound=case["inbound"], kind=None,
                   allowed=allowed)[0]


_AI_RUN = re.compile(r"\(AI-assisted, run (\d+)\)$")  # set_by of an action set by accepting an AI proposal


def _overrides(con, case_id: str) -> dict[tuple[str, str], tuple]:
    """(kind, value) -> (action, basis, AI run id or None)."""
    out = {}
    for k, v, a, b, by in con.execute(
            "SELECT kind, value, action, basis_ts, set_by FROM followups WHERE case_id = ?", [case_id]).fetchall():
        m = _AI_RUN.search(by or "")
        out[(k, v)] = (a, b, int(m.group(1)) if m else None)
    return out


def _verdict_cutoff(con, case_logs: tuple, verdict_log_count: int | None) -> datetime | None:
    """Time of the newest log the analyst had seen when the case got its verdict."""
    from .cases import GROUPED_LOGS
    if not verdict_log_count:
        return None
    row = con.execute(f"""
        WITH g AS ({GROUPED_LOGS} WHERE tenant = ?)
        SELECT ts FROM g WHERE entity = ? AND category = ? AND threat = ?
        ORDER BY ts LIMIT 1 OFFSET ?""", [*case_logs, verdict_log_count - 1]).fetchone()
    return row[0] if row else None


def rows(con, case: dict, case_logs: tuple, iocs: list[dict]) -> dict:
    """Follow-up rows of a case (one per IP, domain, URL or hash) and the case's strongest action.

    `iocs` may carry `enrichment` (from enrich.attach); a malicious verdict only changes the reason, never turns an
    open case into Block: blocking follows a confirmed verdict."""
    from .cases import GROUPED_LOGS, ioc_match
    tenant = case_logs[0]
    overrides = _overrides(con, case["id"])
    cutoff = _verdict_cutoff(con, case_logs, case.get("verdict_log_count")) \
        if case.get("status") == "tp_resolved" else None
    out = []
    for ioc in iocs:
        kind, value = ioc["type"], ioc["value"]
        match = ioc_match(kind, value)
        if not match or ioc.get("shareable") is False:
            continue  # internal hosts are not something to block
        cond, params = match
        allowed, total = con.execute(f"""
            WITH g AS ({GROUPED_LOGS} WHERE tenant = ?)
            SELECT count(*) FILTER (WHERE action IN ('alert', 'allow')), count(*) FROM g
            WHERE entity = ? AND category = ? AND threat = ? AND {cond}""", [*case_logs, *params]).fetchone()
        if not total:
            continue  # found only in a packet payload: no log says what the firewall did
        malicious = (ioc.get("enrichment") or {}).get("verdict") == "malicious"
        suggested, reason = suggest(status=case.get("status"), category=case["category"], inbound=case["inbound"],
                                    kind=kind, allowed=allowed, malicious=malicious)
        action, basis, ai_run = suggested, None, None
        if (kind, value) in overrides:
            action, basis, ai_run = overrides[(kind, value)]
            if action != suggested:
                who = f"Set by accepting AI run #{ai_run}" if ai_run else "Chosen by the analyst"
                reason = f"{who}; the tool suggested {suggested}: {reason}"
        since = basis if action == "Block" and basis else (cutoff if action == "Block" else None)
        still = None
        if since is not None:
            n = con.execute(f"""
                WITH g AS ({GROUPED_LOGS} WHERE tenant = ?)
                SELECT count(*) FROM g WHERE action IN ('alert', 'allow') AND ts > ? AND {cond}""",
                            [tenant, since, *params]).fetchone()[0]
            still = {"since": since.strftime("%Y-%m"), "logs": n} if n else None
        out.append({"type": kind, "target": value, "action": action, "suggested": suggested,
                    "overridden": (kind, value) in overrides, "ai_run": ai_run, "already_blocked": allowed == 0,
                    "allowed_logs": allowed, "logs": total, "reason": reason, "still_allowed": still})
    out.sort(key=lambda r: ACTIONS.index(r["action"]))
    return {"action": strongest(r["action"] for r in out) or case_action(case), "rows": out}


def set_override(con, case_id: str, kind: str, value: str, action: str | None, by: str, now: datetime) -> None:
    """Record the analyst's action for one indicator of a case; None goes back to the suggestion."""
    if action is not None and action not in ACTIONS:
        raise InvalidAction(f"Unknown action {action!r}; expected one of {', '.join(ACTIONS)}")
    con.execute("DELETE FROM followups WHERE case_id = ? AND kind = ? AND value = ?", [case_id, kind, value])
    if action is None:
        return
    tenant = json.loads(con.execute("SELECT case_key FROM cases WHERE id = ?", [case_id]).fetchone()[0])[0]
    basis = con.execute("SELECT max(ts) FROM logs WHERE tenant = ?", [tenant]).fetchone()[0]
    con.execute("INSERT INTO followups VALUES (?, ?, ?, ?, ?, ?, ?)", [case_id, kind, value, action, basis, now, by])


def cases_with_overrides(con, ids: list[str]) -> set[str]:
    if not ids:
        return set()
    return {i for i, in con.execute(
        f"SELECT DISTINCT case_id FROM followups WHERE case_id IN ({', '.join('?' * len(ids))})", ids).fetchall()}
