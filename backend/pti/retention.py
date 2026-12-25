"""How long raw logs are kept, per tenant: three months unless the user chose otherwise. Cases, verdicts and history
are kept for good.

The window is measured back from the newest log of each tenant (data time, not the wall clock), so an
old export opened for a review is never emptied just because it is old.
"""
from __future__ import annotations

from .cases import GROUPED_LOGS

KEEP_ALL = 0
DEFAULT_MONTHS = 3
DAYS = {3: 92, 6: 183, 12: 366, 24: 731}  # the longest these months can be, so no month is cut short
KEEP_DAYS = DAYS[DEFAULT_MONTHS]
PERIODS = [*DAYS, KEEP_ALL]


class InvalidPeriods(ValueError):
    pass


class DeletesLogs(ValueError):
    """The change deletes logs and was not confirmed."""


def period(con, tenant: str) -> int:
    row = con.execute("SELECT months FROM log_retention WHERE tenant = ?", [tenant]).fetchone()
    return DEFAULT_MONTHS if row is None or row[0] is None else row[0]


def _window_start(con, tenant: str, months: int):
    """Oldest timestamp inside the period, or None when the tenant has no logs or keeps everything."""
    if months == KEEP_ALL:
        return None
    return con.execute(f"SELECT max(ts) - INTERVAL {DAYS[months]} DAY FROM logs WHERE tenant = ?",
                       [tenant]).fetchone()[0]


def cutoff(con, tenant: str):
    """Logs before this are not in the database and not imported: they are outside the period, or were deleted under a
    shorter one. A deleted log is only remembered as a count of its case, so importing it again would count it twice.
    None when nothing is cut off."""
    deleted = con.execute("SELECT deleted_before FROM log_retention WHERE tenant = ?", [tenant]).fetchone()
    edges = [e for e in (_window_start(con, tenant, period(con, tenant)), deleted and deleted[0]) if e]
    return max(edges, default=None)


def purge(con, tenant: str) -> int:
    """Delete the tenant's logs older than its period and remember, per case, how many there were."""
    edge = _window_start(con, tenant, period(con, tenant))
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
        if removed:
            con.execute("""INSERT INTO log_retention (tenant, deleted_before) VALUES (?, ?)
                           ON CONFLICT DO UPDATE SET deleted_before = greatest(log_retention.deleted_before,
                                                                               EXCLUDED.deleted_before)""", [tenant, edge])
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise
    return len(removed)


def settings(con) -> dict:
    """The period of every tenant, with what it stores now and how many logs each choice would delete."""
    found = con.execute("""
        SELECT name, count(l.tenant), min(l.ts), max(l.ts)
        FROM (SELECT name FROM tenants UNION SELECT DISTINCT tenant FROM logs) LEFT JOIN logs l ON l.tenant = name
        GROUP BY name ORDER BY lower(name)""").fetchall()
    return {"periods": PERIODS, "default": DEFAULT_MONTHS,
            "tenants": [{"tenant": t, "months": period(con, t), "logs": n, "oldest": first and first.isoformat(),
                         "newest": last and last.isoformat(),
                         "deletes": {str(m): _older(con, t, m) for m in PERIODS}} for t, n, first, last in found]}


def _older(con, tenant: str, months: int) -> int:
    edge = _window_start(con, tenant, months)
    return con.execute("SELECT count(*) FROM logs WHERE tenant = ? AND ts < ?", [tenant, edge]).fetchone()[0] if edge else 0


def change(con, periods: dict[str, int], confirm_delete: bool) -> list[str]:
    """Set the period of the given tenants and delete the logs now outside it. Returns the tenants that lost logs."""
    known = {t["tenant"]: t for t in settings(con)["tenants"]}
    for tenant, months in periods.items():
        if tenant not in known:
            raise InvalidPeriods(f"Unknown tenant: {tenant}")
        if months not in PERIODS:
            raise InvalidPeriods(f"months must be one of {', '.join(map(str, PERIODS))} (0 keeps everything)")
    shrinking = {t: n for t, m in periods.items() if (n := known[t]["deletes"][str(m)])}
    if shrinking and not confirm_delete:
        raise DeletesLogs(f"This deletes {sum(shrinking.values()):,} logs for good. Confirm to go on.")
    for tenant, months in periods.items():
        con.execute("""INSERT INTO log_retention (tenant, months) VALUES (?, ?)
                       ON CONFLICT DO UPDATE SET months = EXCLUDED.months""", [tenant, months])
    for tenant in shrinking:
        purge(con, tenant)
    return list(shrinking)
