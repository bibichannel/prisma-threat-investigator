"""Aggregate numbers for the overview screen."""
from __future__ import annotations

from . import packets
from .cases import GROUPED_LOGS, NOISE_CATEGORIES
from .flow import ALLOWED
from .period import Period

TIERS = ("P1", "P2", "P3")
HIGH = ("High", "Critical")
SPECIAL_IOC_PER_TYPE = 25
_REAL_TARGET = "coalesce(destination_address, '') NOT IN ('', '0.0.0.0', '::', '127.0.0.1', '::1')"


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
        "impact": impact(con, tenant),
        "months": months(con, tenant),
    }


def months(con, tenant: str) -> list[dict]:
    """Per calendar month: log volume, high-severity traffic let through, cases opened and cases active."""
    t = _tiered("WHERE tenant = ?")
    allowed = ", ".join(f"'{a}'" for a in ALLOWED)
    high = ", ".join(f"'{h}'" for h in HIGH)
    rows = con.execute(f"""
        SELECT strftime(ts, '%Y-%m') AS month, count(*),
               count(*) FILTER (WHERE severity IN ({high}) AND action IN ({allowed})),
               count(DISTINCT (entity, category, threat)) FILTER (WHERE tier = 'P1'),
               count(DISTINCT (entity, category, threat)) FILTER (WHERE tier = 'P2'),
               count(DISTINCT (entity, category, threat)) FILTER (WHERE tier = 'P3')
        FROM ({t}) WHERE ts IS NOT NULL GROUP BY month ORDER BY month
    """, [tenant]).fetchall()
    opened = dict(con.execute("""
        SELECT strftime(first_ts, '%Y-%m'), count(*) FROM cases WHERE tenant = ? GROUP BY 1
    """, [tenant]).fetchall())
    return [{"month": m, "logs": n, "high_allowed": ha, "new_cases": opened.get(m, 0),
             "active_cases": {"P1": p1, "P2": p2, "P3": p3}} for m, n, ha, p1, p2, p3 in rows]


def impact(con, tenant: str) -> dict:
    """How far threats reached into the environment, and the indicators that matter."""
    t = _tiered("WHERE tenant = ?")
    allowed = ", ".join(f"'{a}'" for a in ALLOWED)
    high = ", ".join(f"'{h}'" for h in HIGH)
    compromised = con.execute(
        """SELECT count(DISTINCT entity) FROM cases WHERE tenant = ? AND tier = 'P1'
           AND (NOT inbound OR actions LIKE '%alert%' OR actions LIKE '%allow%')""", [tenant]
    ).fetchone()[0]
    high_allowed, high_blocked = con.execute(f"""
        SELECT count(*) FILTER (WHERE action IN ({allowed})),
               count(*) FILTER (WHERE coalesce(action, '') NOT IN ({allowed}))
        FROM logs WHERE tenant = ? AND severity IN ({high})
    """, [tenant]).fetchone()
    targets = con.execute(f"""
        SELECT destination_address, count(DISTINCT source_address), count(*), mode(threat_name_firewall),
               count(*) FILTER (WHERE action IN ({allowed}))
        FROM logs WHERE tenant = ? AND from_zone = 'untrust'
          AND {_REAL_TARGET}
        GROUP BY 1 ORDER BY 3 DESC LIMIT 10
    """, [tenant]).fetchall()
    target_count, source_count = con.execute(f"""
        SELECT count(DISTINCT destination_address), count(DISTINCT source_address)
        FROM logs WHERE tenant = ? AND from_zone = 'untrust' AND {_REAL_TARGET}
    """, [tenant]).fetchone()
    sev_action = con.execute("""
        SELECT severity, action, count(*) FROM logs WHERE tenant = ? GROUP BY ALL ORDER BY 3 DESC
    """, [tenant]).fetchall()
    mitre = con.execute("""
        SELECT mitre, any_value(mitre_name), count(*), sum(log_count) FROM cases
        WHERE tenant = ? AND mitre <> '' GROUP BY mitre ORDER BY 4 DESC
    """, [tenant]).fetchall()
    return {
        "compromised_hosts": compromised,
        "high_allowed": high_allowed,
        "high_blocked": high_blocked,
        "inbound_target_count": target_count,
        "inbound_source_count": source_count,
        "inbound_targets": [{"target": d, "attackers": a, "logs": n, "top_threat": th, "allowed": al}
                            for d, a, n, th, al in targets],
        "severity_action": [{"severity": s, "action": a, "logs": n} for s, a, n in sev_action],
        "mitre": [{"technique": m, "name": nm, "cases": c, "logs": n} for m, nm, c, n in mitre],
        "special_iocs": _special_iocs(con, tenant, t),
    }


def _special_iocs(con, tenant: str, tiered_sql: str) -> list[dict]:
    """Indicators from P1/P2 cases and from packet payloads of any case (proxy/VPN and noise excluded)."""
    noise = ", ".join(f"'{c}'" for c in (*NOISE_CATEGORIES, "dns-proxy"))
    found: dict[tuple, dict] = {}
    rank = {"P1": 0, "P2": 1, "P3": 2}

    def add(kind, value, entity, tier, source, logs=1):
        if not value:
            return
        item = found.setdefault((kind, value), {"type": kind, "value": value, "hosts": set(), "logs": 0,
                                                "tier": tier, "source": source})
        item["hosts"].add(entity)
        item["logs"] += logs
        if rank[tier] < rank[item["tier"]]:
            item["tier"] = tier

    rows = con.execute(f"""
        SELECT entity, tier, inbound, category, file_name, url_domain, file_hash, source_address,
               destination_address, count(*)
        FROM ({tiered_sql}) WHERE tier IN ('P1', 'P2') AND category NOT IN ({noise})
        GROUP BY ALL
    """, [tenant]).fetchall()
    for entity, tier, inbound, category, file_name, url_domain, file_hash, src, dst, n in rows:
        if (category or "").startswith("dns"):
            add("domain", file_name, entity, tier, "dns", n)
        add("domain", url_domain, entity, tier, "url", n)
        add("hash", file_hash, entity, tier, "file", n)
        ext = src if inbound else dst
        if packets.routable(ext):
            add("ip", ext, entity, tier, "traffic", n)
    for entity, tier, packet in con.execute(f"""
        SELECT entity, tier, packet FROM ({tiered_sql})
        WHERE coalesce(packet, '') <> '' AND coalesce(category, '') NOT IN ({noise})
    """, [tenant]).fetchall():
        for ioc in packets.decode(packet).get("iocs", []):
            if ioc["type"] in ("url", "domain", "ip", "command"):
                add(ioc["type"], ioc["value"], entity, tier, "packet")
    out = [{**i, "hosts": len(i["hosts"])} for i in found.values()]
    out.sort(key=lambda i: (rank[i["tier"]], -i["hosts"], -i["logs"], i["value"]))
    per_type: dict[str, int] = {}
    kept = []
    for i in out:  # keep the best of every type so packet URLs are not crowded out by domains
        per_type[i["type"]] = per_type.get(i["type"], 0) + 1
        if per_type[i["type"]] <= SPECIAL_IOC_PER_TYPE:
            kept.append(i)
    return kept


def tenants(con) -> list[dict]:
    rows = con.execute("""
        SELECT tenant, count(*), min(ts), max(ts) FROM logs GROUP BY tenant ORDER BY tenant
    """).fetchall()
    return [{"tenant": t, "logs": n, "first_ts": a and a.isoformat(), "last_ts": b and b.isoformat()}
            for t, n, a, b in rows]


def period_stats(con, tenant: str, date_from: str | None = None, date_to: str | None = None,
                 location: str | None = None) -> dict:
    """Numbers for one tenant and period: report material (KPIs, categories, time pattern, MITRE, top users)."""
    p = Period(tenant, date_from, date_to, location)
    allowed = ", ".join(f"'{a}'" for a in ALLOWED)
    high = ", ".join(f"'{h}'" for h in HIGH)
    tiered = f"""
        WITH g AS ({GROUPED_LOGS} {p.where})
        SELECT g.*, c.id AS case_id, c.tier, c.mitre, c.mitre_name FROM g JOIN cases c
          ON c.tenant = g.tenant AND c.entity = g.entity AND c.category = g.category AND c.threat = g.threat
    """
    logs, high_allowed, high_blocked = con.execute(f"""
        SELECT count(*), count(*) FILTER (WHERE severity IN ({high}) AND action IN ({allowed})),
               count(*) FILTER (WHERE severity IN ({high}) AND coalesce(action, '') NOT IN ({allowed}))
        FROM logs {p.where}""", p.params).fetchone()
    by_tier = dict(con.execute(f"SELECT tier, count(DISTINCT case_id) FROM ({tiered}) GROUP BY tier",
                               p.params).fetchall())
    categories = con.execute(f"""
        SELECT category, count(*), count(DISTINCT case_id), count(*) FILTER (WHERE action IN ({allowed})),
               count(*) FILTER (WHERE inbound), count(*) FILTER (WHERE inbound AND action IN ({allowed}))
        FROM ({tiered}) GROUP BY category ORDER BY 2 DESC, 1""", p.params).fetchall()
    week = [[0] * 24 for _ in range(7)]
    for dow, hour, n in con.execute(f"""
        SELECT isodow(ts) - 1, hour(ts), count(*) FROM logs {p.where} AND ts IS NOT NULL GROUP BY ALL""",
                                    p.params).fetchall():
        week[dow][hour] = n
    top = con.execute(f"""
        WITH g AS ({GROUPED_LOGS} {p.where})
        SELECT entity, count(*) AS n FROM g GROUP BY entity ORDER BY n DESC, entity LIMIT 10""", p.params).fetchall()
    mitre = con.execute(f"""
        SELECT mitre, any_value(mitre_name), count(DISTINCT case_id), count(*) FROM ({tiered})
        WHERE coalesce(mitre, '') <> '' GROUP BY mitre ORDER BY 4 DESC""", p.params).fetchall()
    sev_action = con.execute(f"""
        SELECT severity, action, count(*) FROM logs {p.where} GROUP BY ALL ORDER BY 3 DESC""", p.params).fetchall()
    targets = con.execute(f"""
        SELECT destination_address, count(DISTINCT source_address), count(*), mode(threat_name_firewall),
               count(*) FILTER (WHERE action IN ({allowed}))
        FROM logs {p.where} AND from_zone = 'untrust' AND {_REAL_TARGET}
        GROUP BY 1 ORDER BY 3 DESC, 1 LIMIT 10""", p.params).fetchall()
    return {
        "tenant": tenant, "date_from": date_from, "date_to": date_to, "location": location,
        "kpis": {"logs": logs, "high_allowed": high_allowed, "high_blocked": high_blocked,
                 "cases": {t: by_tier.get(t, 0) for t in TIERS}},
        "categories": [{"category": c, "logs": n, "cases": k, "allowed": a, "inbound": i,
                        "inbound_allowed": ia} for c, n, k, a, i, ia in categories],
        "hour_of_week": week,
        "top_users": [{"entity": e, "logs": n} for e, n in top],
        "mitre": [{"technique": m, "name": nm, "cases": c, "logs": n} for m, nm, c, n in mitre],
        "severity_action": [{"severity": s, "action": a, "logs": n} for s, a, n in sev_action],
        "inbound_targets": [{"target": d, "attackers": a, "logs": n, "top_threat": th, "allowed": al}
                            for d, a, n, th, al in targets],
    }
