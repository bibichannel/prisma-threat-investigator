"""Customer-facing insights beyond one month's statistics: Prisma Access locations, countries (threat map),
the monthly trend with time to resolve, and the analyst's open-work view.
"""
from __future__ import annotations

import re
import statistics
from datetime import datetime

from . import gaps, verdicts
from .cases import GROUPED_LOGS
from .period import Period

ALLOWED = ("alert", "allow")
HIGH = ("High", "Critical")
TREND_MONTHS = 6
OLDEST_OPEN = 10
# Codes the firewall uses for places that are not countries; real ISO codes go on the map.
SPECIAL_LOCATIONS = {"A1": "Anonymous proxy", "A2": "Satellite provider", "O1": "Other country",
                     "EU": "Europe (unspecified)", "AP": "Asia/Pacific (unspecified)"}
_COUNTRY = re.compile(r"^[A-Z]{2}$")


def _in(values) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _tiered(period: Period) -> str:
    return f"""
        WITH g AS ({GROUPED_LOGS} {period.where})
        SELECT g.*, c.id AS case_id, c.tier FROM g JOIN cases c
          ON c.tenant = g.tenant AND c.entity = g.entity AND c.category = g.category AND c.threat = g.threat
    """


# ---- Prisma Access locations ----------------------------------------------------------------

def locations(con, tenant: str, date_from: str | None = None, date_to: str | None = None) -> list[dict]:
    """Per Prisma Access location (mobile-user region, remote network or service connection)."""
    p = Period(tenant, date_from, date_to)
    rows = con.execute(f"""
        SELECT coalesce(nullif(prisma_access_location, ''), '(none)') AS loc, count(*),
               count(DISTINCT entity) FILTER (WHERE NOT inbound),
               count(*) FILTER (WHERE severity IN ({_in(HIGH)}) AND action IN ({_in(ALLOWED)})),
               count(*) FILTER (WHERE severity IN ({_in(HIGH)}) AND coalesce(action, '') NOT IN ({_in(ALLOWED)})),
               count(*) FILTER (WHERE action IN ({_in(ALLOWED)})),
               count(DISTINCT case_id) FILTER (WHERE tier = 'P1'),
               count(DISTINCT case_id) FILTER (WHERE tier = 'P2')
        FROM ({_tiered(p)}) GROUP BY loc ORDER BY 2 DESC, loc""", p.params).fetchall()
    return [{"location": loc, "logs": n, "users": u, "high_allowed": ha, "high_blocked": hb,
             "allowed_pct": round(100 * al / n, 1) if n else 0.0, "cases": {"P1": p1, "P2": p2}}
            for loc, n, u, ha, hb, al, p1, p2 in rows]


# ---- countries --------------------------------------------------------------------------------

def geo(con, tenant: str, date_from: str | None = None, date_to: str | None = None,
        location: str | None = None) -> dict:
    """Where inbound attacks come from, and where traffic that was let out went (SLS location columns)."""
    p = Period(tenant, date_from, date_to, location)
    inbound = con.execute(f"""
        SELECT source_location, count(*), count(DISTINCT source_address),
               count(*) FILTER (WHERE action IN ({_in(ALLOWED)}))
        FROM logs {p.where} AND from_zone = 'untrust' GROUP BY 1 ORDER BY 2 DESC, 1""", p.params).fetchall()
    outbound = con.execute(f"""
        WITH g AS ({GROUPED_LOGS} {p.where})
        SELECT destination_location, count(*), count(DISTINCT entity),
               count(*) FILTER (WHERE severity IN ({_in(HIGH)}))
        FROM g WHERE NOT inbound AND action IN ({_in(ALLOWED)}) GROUP BY 1 ORDER BY 2 DESC, 1""",
                           p.params).fetchall()
    other: dict[str, int] = {}
    for code, n, *_ in (*inbound, *outbound):
        if code in SPECIAL_LOCATIONS:
            other[code] = other.get(code, 0) + n
    return {
        "inbound": [{"country": c, "logs": n, "sources": s, "allowed": a}
                    for c, n, s, a in inbound if _is_country(c)],
        "outbound_allowed": [{"country": c, "logs": n, "users": u, "high": h}
                             for c, n, u, h in outbound if _is_country(c)],
        "other": [{"code": c, "label": SPECIAL_LOCATIONS[c], "logs": n}
                  for c, n in sorted(other.items(), key=lambda kv: -kv[1])],
    }


def _is_country(code: str | None) -> bool:
    return bool(code and _COUNTRY.match(code) and code not in SPECIAL_LOCATIONS)


# ---- monthly trend ------------------------------------------------------------------------------

def trend(con, tenant: str, location: str | None = None, months: int = TREND_MONTHS) -> list[dict]:
    """Last `months` months: volume, High/Critical let through, active cases, decisions on the cases that
    started that month (false-positive rate, median hours from opening to verdict) and the policy gaps found."""
    p = Period(tenant, location=location)
    rows = con.execute(f"""
        SELECT strftime(ts, '%Y-%m') AS month, count(*),
               count(*) FILTER (WHERE severity IN ({_in(HIGH)}) AND action IN ({_in(ALLOWED)})),
               count(DISTINCT case_id) FILTER (WHERE tier = 'P1'),
               count(DISTINCT case_id) FILTER (WHERE tier = 'P2'),
               count(DISTINCT case_id) FILTER (WHERE tier = 'P3')
        FROM ({_tiered(p)}) WHERE ts IS NOT NULL GROUP BY month ORDER BY month DESC LIMIT {int(months)}""",
                       p.params).fetchall()
    decisions = con.execute(f"""
        WITH started AS (SELECT case_id, strftime(min(ts), '%Y-%m') AS month FROM ({_tiered(p)}) GROUP BY case_id),
        verdict AS (SELECT case_id, min(created_at) AS at FROM case_events
                    WHERE status IN ({_in(verdicts.VERDICTS)}) GROUP BY case_id)
        SELECT s.month, c.status, c.opened_at, v.at
        FROM started s JOIN cases c ON c.id = s.case_id LEFT JOIN verdict v ON v.case_id = s.case_id
        WHERE c.status IN ({_in(verdicts.VERDICTS)})
          AND c.opened_import IS NOT NULL  -- cases from before opening times were recorded have no real one
        """, p.params).fetchall()
    per_month: dict[str, list] = {}
    for month, status, opened, decided_at in decisions:
        per_month.setdefault(month, []).append((status, opened, decided_at))
    out = []
    for month, logs, high_allowed, p1, p2, p3 in reversed(rows):
        decided = per_month.get(month, [])
        hours = [(at - opened).total_seconds() / 3600 for _, opened, at in decided if opened and at and at >= opened]
        fps = sum(1 for status, *_ in decided if status == "false_positive")
        benign = sum(1 for status, *_ in decided if status == "benign")
        y, m = map(int, month.split("-"))
        last_day = (datetime(y + m // 12, m % 12 + 1, 1) - datetime(y, m, 1)).days
        found = gaps.detect(con, tenant, f"{month}-01", f"{month}-{last_day:02d}", location)
        out.append({"month": month, "logs": logs, "high_allowed": high_allowed,
                    "cases": {"P1": p1, "P2": p2, "P3": p3}, "decided": len(decided),
                    "false_positive_rate": round(100 * fps / len(decided), 1) if decided else None,
                    "benign_rate": round(100 * benign / len(decided), 1) if decided else None,
                    "mttr_hours": round(statistics.median(hours), 1) if hours else None,
                    "gaps": [g["id"] for g in found]})
    return out


# ---- analyst's open work ------------------------------------------------------------------------

def triage(con, tenant: str, now: datetime) -> dict:
    """Open cases by priority and status, the oldest open P1/P2 cases (P1 first, then oldest, then highest score;
    cases from the same import share an age, so the score decides their order), what the last import added, and how much
    of the P1/P2 work has a verdict."""
    open_counts = {t: {s: 0 for s in verdicts.OPEN} for t in ("P1", "P2", "P3")}
    for tier, status, n in con.execute(f"""
            SELECT tier, status, count(*) FROM cases WHERE tenant = ? AND status IN ({_in(verdicts.OPEN)})
            GROUP BY ALL""", [tenant]).fetchall():
        open_counts[tier][status] = n
    oldest = con.execute(f"""
        SELECT id, entity, threat, tier, status, opened_at, log_count, score FROM cases
        WHERE tenant = ? AND tier IN ('P1', 'P2') AND status IN ({_in(verdicts.OPEN)})
        ORDER BY tier, opened_at NULLS LAST, score DESC, id LIMIT {OLDEST_OPEN}""", [tenant]).fetchall()
    new_last = con.execute("""
        SELECT count(*) FROM cases WHERE tenant = ?
          AND opened_import = (SELECT max(id) FROM imports WHERE tenant = ?)""", [tenant, tenant]).fetchone()[0]
    total, decided = con.execute(f"""
        SELECT count(*), count(*) FILTER (WHERE status IN ({_in(verdicts.VERDICTS)}))
        FROM cases WHERE tenant = ? AND base_tier IN ('P1', 'P2')""", [tenant]).fetchone()
    return {
        "open": open_counts,
        "oldest_open": [{"id": i, "entity": e, "threat": t, "tier": tier, "status": s, "logs": n, "score": sc,
                         "opened_at": o and o.isoformat(), "age_days": (now - o).days if o else None}
                        for i, e, t, tier, s, o, n, sc in oldest],
        # The list above is capped; this says how many open P1/P2 cases there are in all.
        "open_p1_p2": sum(sum(open_counts[t].values()) for t in ("P1", "P2")),
        "new_last_import": new_last,
        "decided_pct": round(100 * decided / total, 1) if total else 0.0,
        "p1_p2_total": total,
    }
