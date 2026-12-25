"""Related cases as a topology: this case and its related cases, the threats they are about, and the indicators they
share, with what the firewall did to the traffic (let through, sinkholed, blocked).

Built from a case's details (`cases.get_case`), so it covers the first `RELATED_TOP` cases of the related list, whatever
their status: a closed case that let a shared indicator through still matters.
"""
from __future__ import annotations

from . import enrich
from .cases import GROUPED_LOGS, RELATED_TOP, SAME_THREAT, ioc_match
from .flow import ALLOWED

OUTCOMES = ("allowed", "sinkhole", "blocked")
OUTCOME_SQL = (f"CASE WHEN action IN {ALLOWED} THEN 'allowed' WHEN action = 'sinkhole' THEN 'sinkhole' "
               "ELSE 'blocked' END")
JOIN_CASES = ("JOIN cases c ON c.tenant = g.tenant AND c.entity = g.entity AND c.category = g.category "
              "AND c.threat = g.threat")


def build(con, case: dict) -> dict:
    related = case["related"][:RELATED_TOP]
    members = [case["id"], *(r["id"] for r in related)]
    in_ids = ", ".join("?" * len(members))
    info = {row[0]: row for row in con.execute(f"""
        SELECT id, entity, tier, status, inbound, threat, category, mitre, mitre_name FROM cases
        WHERE id IN ({in_ids})""", members).fetchall()}
    shared = {v for r in related for v in r["shared"] if v != SAME_THREAT}
    iocs = [dict(i) for i in case["iocs"] if i["value"] in shared and ioc_match(i["type"], i["value"])]
    enrich.attach(con, iocs)

    per_outcome = con.execute(f"""
        WITH g AS ({GROUPED_LOGS} WHERE tenant = ?)
        SELECT c.id, {OUTCOME_SQL} AS outcome, count(*) FROM g {JOIN_CASES}
        WHERE c.id IN ({in_ids}) GROUP BY ALL""", [case["tenant"], *members]).fetchall()
    hits = []
    if iocs:
        parts, params = [], []
        for i in iocs:
            cond, args = ioc_match(i["type"], i["value"])
            parts.append(f"SELECT ? AS ioc, * FROM g WHERE {cond}")
            params += [i["value"], *args]
        hits = con.execute(f"""
            WITH g AS ({GROUPED_LOGS} WHERE tenant = ?), h AS ({' UNION ALL '.join(parts)})
            SELECT g.ioc, c.id, {OUTCOME_SQL} AS outcome, count(*),
                   list(DISTINCT g.rule ORDER BY g.rule) FILTER (WHERE coalesce(g.rule, '') <> '')
            FROM h AS g {JOIN_CASES} WHERE c.id IN ({in_ids}) GROUP BY ALL""",
                           [case["tenant"], *params, *members]).fetchall()

    order = {cid: n for n, cid in enumerate(members)}
    cases_out = [{"id": cid, "entity": info[cid][1], "tier": info[cid][2], "status": info[cid][3],
                  "inbound": info[cid][4], "threat": info[cid][5], "self": cid == case["id"]}
                 for cid in members if cid in info]
    threats: dict[str, dict] = {}
    for cid in members:
        if cid in info:
            _, _, _, _, _, threat, category, mitre, mitre_name = info[cid]
            threats.setdefault(threat, {"threat": threat, "category": category, "mitre": mitre,
                                        "mitre_name": mitre_name})
    case_threat = sorted(({"case": cid, "threat": info[cid][5], "outcome": outcome, "logs": n}
                          for cid, outcome, n in per_outcome),
                         key=lambda e: (order[e["case"]], OUTCOMES.index(e["outcome"])))

    threat_indicator: dict[tuple, int] = {}
    stats = {i["value"]: {"cases": set(), "allowed": 0, "stopped": 0, "allowed_by": set()} for i in iocs}
    let_through: dict[tuple, dict] = {}
    for ioc, cid, outcome, n, rules in hits:
        key = (info[cid][5], ioc)
        threat_indicator[key] = threat_indicator.get(key, 0) + n
        s = stats[ioc]
        s["cases"].add(cid)
        if outcome == "allowed":
            s["allowed"] += n
            s["allowed_by"].add(info[cid][1])
            path = let_through.setdefault((cid, ioc), {"case": cid, "entity": info[cid][1], "indicator": ioc,
                                                       "logs": 0, "rules": []})
            path["logs"] += n
            path["rules"] = sorted({*path["rules"], *(rules or [])})
        else:
            s["stopped"] += n
    threat_rank = {t: n for n, t in enumerate(threats)}
    ioc_rank = {i["value"]: n for n, i in enumerate(iocs)}
    return {
        "cases": cases_out,
        "threats": list(threats.values()),
        "indicators": [{"type": i["type"], "value": i["value"], "enrichment": i.get("enrichment"),
                        "shareable": i.get("shareable"),
                        "cases": len(stats[i["value"]]["cases"]), "allowed": stats[i["value"]]["allowed"],
                        "stopped": stats[i["value"]]["stopped"],
                        "allowed_by": sorted(stats[i["value"]]["allowed_by"])} for i in iocs],
        "case_threat": case_threat,
        "threat_indicator": [{"threat": t, "indicator": i, "logs": n} for (t, i), n in sorted(
            threat_indicator.items(), key=lambda kv: (threat_rank[kv[0][0]], ioc_rank[kv[0][1]]))],
        "let_through": sorted(let_through.values(), key=lambda p: (-p["logs"], order[p["case"]], p["indicator"])),
    }
