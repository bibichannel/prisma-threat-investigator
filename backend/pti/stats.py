"""Aggregate numbers for the overview screen."""
from __future__ import annotations

from .cases import GROUPED_LOGS

TIERS = ("P1", "P2", "P3")


def _tiered(tenant_filter: str) -> str:
    return f"""
        WITH g AS ({GROUPED_LOGS} {tenant_filter})
        SELECT g.*, c.tier FROM g JOIN cases c
          ON c.tenant = g.tenant AND c.entity = g.entity AND c.category = g.category AND c.threat = g.threat
    """


def overview(con, tenant: str) -> dict:
    t = _tiered("WHERE tenant = ?")
    logs = con.execute("SELECT count(*) FROM logs WHERE tenant = ?", [tenant]).fetchone()[0]
    case_counts = dict(con.execute("SELECT tier, count(*) FROM cases WHERE tenant = ? GROUP BY tier",
                                   [tenant]).fetchall())
    tier_logs = dict(con.execute(f"SELECT tier, count(*) FROM ({t}) GROUP BY tier", [tenant]).fetchall())
    daily_rows = con.execute(f"""
        SELECT strftime(CAST(ts AS DATE), '%Y-%m-%d') AS day, tier, count(*) FROM ({t})
        WHERE ts IS NOT NULL GROUP BY ALL ORDER BY day
    """, [tenant]).fetchall()
    daily: dict[str, dict] = {}
    for day, tier, n in daily_rows:
        daily.setdefault(day, {"day": day, **{k: 0 for k in TIERS}})[tier] = n
    top = con.execute(f"""
        WITH g AS ({GROUPED_LOGS} WHERE tenant = ?)
        SELECT entity, count(*) AS n FROM g GROUP BY entity ORDER BY n DESC, entity LIMIT 10
    """, [tenant]).fetchall()
    period = con.execute("SELECT min(ts), max(ts) FROM logs WHERE tenant = ?", [tenant]).fetchone()
    return {
        "tenant": tenant,
        "logs": logs,
        "period": [p and p.isoformat() for p in period],
        "cases": {k: case_counts.get(k, 0) for k in TIERS},
        "tier_logs": {k: tier_logs.get(k, 0) for k in TIERS},
        "daily": list(daily.values()),
        "top_entities": [{"entity": e, "logs": n} for e, n in top],
    }


def tenants(con) -> list[dict]:
    rows = con.execute("""
        SELECT tenant, count(*), min(ts), max(ts) FROM logs GROUP BY tenant ORDER BY tenant
    """).fetchall()
    return [{"tenant": t, "logs": n, "first_ts": a and a.isoformat(), "last_ts": b and b.isoformat()}
            for t, n, a, b in rows]
