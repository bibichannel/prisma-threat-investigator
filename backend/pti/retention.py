"""Raw logs are kept for three months; cases, verdicts and history are kept for good.

The window is measured back from the newest log of each tenant (data time, not the wall clock), so an
old export opened for a review is never emptied just because it is old.
"""
from __future__ import annotations

from .cases import GROUPED_LOGS

KEEP_DAYS = 92


def cutoff(con, tenant: str):
    """Oldest timestamp still kept for the tenant, or None when it has no logs."""
    return con.execute(f"SELECT max(ts) - INTERVAL {KEEP_DAYS} DAY FROM logs WHERE tenant = ?",
                       [tenant]).fetchone()[0]


def purge(con, tenant: str) -> int:
    """Delete the tenant's logs older than the window and remember, per case, how many there were."""
    edge = cutoff(con, tenant)
    if edge is None:
        return 0
    con.execute("BEGIN")
    try:
        con.execute(f"""
            INSERT INTO purged (tenant, entity, category, threat, logs, first_ts)
            WITH g AS ({GROUPED_LOGS} WHERE tenant = ? AND ts < ?)
            SELECT tenant, entity, category, threat, count(*), min(ts) FROM g GROUP BY ALL
            ON CONFLICT DO UPDATE SET logs = purged.logs + EXCLUDED.logs,
                                      first_ts = least(purged.first_ts, EXCLUDED.first_ts)
        """, [tenant, edge])
        removed = con.execute("DELETE FROM logs WHERE tenant = ? AND ts < ? RETURNING 1", [tenant, edge]).fetchall()
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise
    return len(removed)
