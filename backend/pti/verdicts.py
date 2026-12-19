"""Case status, notes and verdicts, and how a verdict changes a case's tier.

A verdict is remembered against the case's log count at that moment, so logs that
arrive in later imports are visible: a false positive or benign case stays P3 but shows
how many new logs came in; a resolved true positive that gets new logs is "recurring".
"""
from __future__ import annotations

import getpass
from datetime import datetime, timezone

STATUSES = ("new", "investigating", "tp_resolved", "benign", "false_positive", "risk_accepted")
VERDICTS = ("tp_resolved", "benign", "false_positive", "risk_accepted")  # final decisions
# Verdicts that say "not a threat": the case drops to P3 and stays out of reports.
NOT_A_THREAT = {"false_positive": "marked false positive", "benign": "marked benign"}
OPEN = ("new", "investigating")
FP_MAX_SCORE = 39


class InvalidStatus(ValueError):
    pass


def effective(*, base_tier: str, base_score: int, base_reason: str, status: str | None,
              log_count: int, verdict_log_count: int | None) -> tuple[str, int, str]:
    """Tier, score and reason shown for a case once its verdict is applied."""
    if status not in NOT_A_THREAT:
        return base_tier, base_score, base_reason
    new_logs = max(0, log_count - (verdict_log_count or log_count))
    note = NOT_A_THREAT[status] + (f"; {new_logs} new logs since" if new_logs else "")
    return "P3", min(base_score, FP_MAX_SCORE), f"{note}; was {base_tier}: {base_reason}"


def follow_up(status: str | None, log_count: int, verdict_log_count: int | None) -> dict:
    """New logs since the verdict, and whether a resolved true positive came back."""
    new_logs = max(0, log_count - verdict_log_count) if status in VERDICTS and verdict_log_count is not None else 0
    return {"new_since_verdict": new_logs, "recurring": status == "tp_resolved" and new_logs > 0}


def analyst() -> str:
    """Name recorded on history entries: the OS account running the tool (no login in this app)."""
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - no account name available
        return "unknown"


def set_status(con, case_ids: list[str], status: str | None, note: str | None, now: datetime | None = None,
               ai_run: int | None = None) -> int:
    """Record a status change and/or note on cases, all or nothing; returns how many cases were updated.

    `ai_run` marks the change as an accepted AI proposal: the history entry carries the run's id.

    Saving the status a case already has adds the note but keeps the verdict baseline, so
    "recurring" and "new logs since verdict" are not reset.
    """
    note = (note or "").strip() or None
    if status is None and note is None:
        raise InvalidStatus("Give a status, a note, or both")
    if status is not None and status not in STATUSES:
        raise InvalidStatus(f"Unknown status {status!r}; expected one of {', '.join(STATUSES)}")
    by, updated = analyst(), 0
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    con.execute("BEGIN TRANSACTION")
    try:
        for cid in case_ids:
            row = con.execute("SELECT base_tier, base_score, base_reason, log_count, status FROM cases WHERE id = ?",
                              [cid]).fetchone()
            if not row:
                continue
            base_tier, base_score, base_reason, log_count, current = row
            changes = status if status != current else None
            if changes is None and note is None:
                continue
            con.execute("INSERT INTO case_events (case_id, created_at, status, note, changed_by, ai_run) "
                        "VALUES (?, ?, ?, ?, ?, ?)", [cid, now, changes, note, by, ai_run])
            if changes is not None:
                verdict_count = log_count if status in VERDICTS else None
                tier, score, reason = effective(base_tier=base_tier, base_score=base_score, base_reason=base_reason,
                                                status=status, log_count=log_count, verdict_log_count=verdict_count)
                con.execute("UPDATE cases SET status = ?, verdict_log_count = ?, tier = ?, score = ?, reason = ? "
                            "WHERE id = ?", [status, verdict_count, tier, score, reason, cid])
            updated += 1
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise
    return updated


def exists(con, case_id: str) -> bool:
    return con.execute("SELECT 1 FROM cases WHERE id = ?", [case_id]).fetchone() is not None


def events(con, case_id: str) -> list[dict]:
    """History of a case; `ai_run` is the id of the AI run whose proposal the analyst accepted, else None."""
    rows = con.execute("SELECT created_at, status, note, changed_by, ai_run FROM case_events WHERE case_id = ? "
                       "ORDER BY id", [case_id]).fetchall()
    return [{"at": at.isoformat(), "status": s, "note": n, "by": by, "ai_run": run} for at, s, n, by, run in rows]
