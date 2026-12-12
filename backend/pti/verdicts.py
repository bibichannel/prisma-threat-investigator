"""Case status, notes and verdicts, and how a verdict changes a case's tier.

A verdict is remembered against the case's log count at that moment, so logs that
arrive in later imports are visible: a false positive stays P3 but shows how many
new logs came in; a resolved true positive that gets new logs is "recurring".
"""
from __future__ import annotations

STATUSES = ("new", "investigating", "tp_resolved", "false_positive", "risk_accepted")
VERDICTS = ("tp_resolved", "false_positive", "risk_accepted")  # final decisions
FP_MAX_SCORE = 39


class InvalidStatus(ValueError):
    pass


def effective(*, base_tier: str, base_score: int, base_reason: str, status: str | None,
              log_count: int, verdict_log_count: int | None) -> tuple[str, int, str]:
    """Tier, score and reason shown for a case once its verdict is applied."""
    if status != "false_positive":
        return base_tier, base_score, base_reason
    new = max(0, log_count - (verdict_log_count or log_count))
    note = "marked false positive" + (f"; {new} new logs since" if new else "")
    return "P3", min(base_score, FP_MAX_SCORE), f"{note}; was {base_tier}: {base_reason}"


def follow_up(status: str | None, log_count: int, verdict_log_count: int | None) -> dict:
    """New logs since the verdict, and whether a resolved true positive came back."""
    new = max(0, log_count - verdict_log_count) if status in VERDICTS and verdict_log_count is not None else 0
    return {"new_since_verdict": new, "recurring": status == "tp_resolved" and new > 0}


def set_status(con, case_ids: list[str], status: str | None, note: str | None) -> int:
    """Record a status change and/or note on cases; returns how many cases exist and were updated."""
    if status is not None and status not in STATUSES:
        raise InvalidStatus(f"Unknown status {status!r}; expected one of {', '.join(STATUSES)}")
    updated = 0
    for cid in case_ids:
        row = con.execute("SELECT base_tier, base_score, base_reason, log_count FROM cases WHERE id = ?",
                          [cid]).fetchone()
        if not row:
            continue
        base_tier, base_score, base_reason, log_count = row
        con.execute("INSERT INTO case_events (case_id, status, note) VALUES (?, ?, ?)", [cid, status, note])
        if status is not None:
            verdict_count = log_count if status in VERDICTS else None
            tier, score, reason = effective(base_tier=base_tier, base_score=base_score, base_reason=base_reason,
                                            status=status, log_count=log_count, verdict_log_count=verdict_count)
            con.execute("UPDATE cases SET status = ?, verdict_log_count = ?, tier = ?, score = ?, reason = ? "
                        "WHERE id = ?", [status, verdict_count, tier, score, reason, cid])
        updated += 1
    return updated


def events(con, case_id: str) -> list[dict]:
    rows = con.execute("SELECT created_at, status, note FROM case_events WHERE case_id = ? ORDER BY id", [case_id]).fetchall()
    return [{"at": at.isoformat(), "status": s, "note": n} for at, s, n in rows]
