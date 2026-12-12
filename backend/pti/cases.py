"""Case engine: groups logs into cases, scores them and assigns a tier.

A case is one (tenant, entity, category, threat) over all time. The entity is the
source user (or source IP when no user); traffic from the internet is grouped by the
internal target instead. All proxy/VPN-avoidance domains of one entity form one case.
"""
from __future__ import annotations

from datetime import datetime, timezone

import json
import math

import duckdb

from . import packets, playbooks, verdicts

SEV_WEIGHT = {"Critical": 40, "High": 30, "Medium": 15, "Low": 6, "Informational": 2}
P1_CATEGORIES = {"dns-c2", "botnet", "dns-malware", "cryptominer", "dns-phishing", "hacktool"}
P2_CATEGORIES = {"dns-proxy", "grayware", "dns-grayware", "ddns", "dns-ddns", "insecure-credentials", "brute-force",
                 "code-execution", "inline-cloud-exploit", "overflow", "info-leak", "pe"}
NOISE_CATEGORIES = {"dns-parked", "dns-benign", "dns-adtracking", "dns-new-domain", "protocol-anomaly"}
MALWARE_SUBTYPE = "wildfire-virus"
PROXY_THREAT = "Proxy/VPN avoidance (all domains)"
REPEAT_P2 = 50
EVIDENCE_LIMIT = 200  # newest logs shown on a case
QUEUE_LIMIT = 500  # entity groups returned by the queue

MITRE = {
    "dns-proxy": ("T1090", "Proxy"), "dns-c2": ("T1071.004", "Application Layer Protocol: DNS"),
    "botnet": ("T1071", "Application Layer Protocol"), "dns-malware": ("T1071.004", "Application Layer Protocol: DNS"),
    "cryptominer": ("T1496", "Resource Hijacking"), "dns-phishing": ("T1566", "Phishing"),
    "code-execution": ("T1190", "Exploit Public-Facing Application"), "brute-force": ("T1110", "Brute Force"),
    "info-leak": ("T1595", "Active Scanning"), "inline-cloud-exploit": ("T1059", "Command and Scripting Interpreter"),
    "overflow": ("T1203", "Exploitation for Client Execution"), "dns-ddns": ("T1568", "Dynamic Resolution"),
    "grayware": ("T1583.001", "Acquire Infrastructure: Domains"), "ddns": ("T1568", "Dynamic Resolution"),
    "dns-grayware": ("T1583.001", "Acquire Infrastructure: Domains"),
    "dns-new-domain": ("T1583.001", "Acquire Infrastructure: Domains"),
    "dns-parked": ("T1583.001", "Acquire Infrastructure: Domains"),
    "insecure-credentials": ("T1552", "Unsecured Credentials"), "pe": ("T1204.002", "User Execution: Malicious File"),
    "hacktool": ("T1588.002", "Obtain Capabilities: Tool"), "protocol-anomaly": ("T1071.001", "Web Protocols"),
}

GROUPED_LOGS = """
    SELECT tenant,
           CASE WHEN from_zone = 'untrust' THEN 'Internet → ' || coalesce(destination_address, '?')
                ELSE coalesce(nullif(source_user, ''), source_address) END AS entity,
           threat_category AS category,
           CASE WHEN threat_category = 'dns-proxy' THEN '{proxy}' ELSE threat_name_firewall END AS threat,
           from_zone = 'untrust' AS inbound,
           *
    FROM logs
""".format(proxy=PROXY_THREAT)


def case_key(tenant, entity, category, threat) -> str:
    return json.dumps([tenant, entity, category, threat], ensure_ascii=False)


def classify(*, category, top_severity, actions, inbound, malware, count, days):
    """Return (tier, score, reason). Pure function: the rules of the spec."""
    allowed = "alert" in actions
    high = top_severity in ("High", "Critical")
    reasons = []
    if allowed:
        reasons.append("traffic was allowed (action=alert)")
    if "sinkhole" in actions and category not in NOISE_CATEGORIES:
        reasons.append("host queried a malicious domain (DNS sinkhole)")
    if malware:
        reasons.append("WildFire flagged a malicious file")
    if inbound:
        reasons.append("attack from the internet" + (" (blocked)" if not allowed else ""))
    if count >= REPEAT_P2:
        reasons.append(f"repeated {count} times")
    reasons.append(f"top severity {top_severity}")

    if inbound and not allowed:
        tier = "P2" if high and count >= 3 else "P3"
    elif category in P1_CATEGORIES or malware or (allowed and high):
        tier = "P1"
    elif category in P2_CATEGORIES or (count >= REPEAT_P2 and category not in NOISE_CATEGORIES):
        tier = "P2"
    else:
        tier = "P3"

    raw = SEV_WEIGHT.get(top_severity, 2)
    raw += 15 if (allowed and high) else 8 if allowed else 0
    if category in P1_CATEGORIES or malware:
        raw += 45 if category in ("dns-c2", "botnet") else 35
    elif category == "dns-proxy":
        raw += 10
    raw += min(15, round(5 * math.log10(count + 1))) + min(10, days // 3)
    if category in NOISE_CATEGORIES:
        raw -= 15
    if tier == "P1":
        score = 70 + min(29, round(raw * 0.3))
    elif tier == "P2":
        score = 40 + min(29, round(raw * 0.3))
    else:
        score = max(1, min(39, round(raw * 0.45)))
    return tier, score, "; ".join(reasons)


ALLOWED_ACTIONS = ("alert", "allow")
_RANK = {"P1": 0, "P2": 1, "P3": 2}
_FLOOR = {"P1": 75, "P2": 45}


def linked_indicators(con, tenant: str, period=None) -> dict[tuple, tuple[bool, str, str]]:
    """Cases whose indicator was blocked in one case but allowed in another.

    Indicators: the attacking IP of inbound traffic, queried domains, URL domains and file
    hashes (proxy/VPN and noise categories excluded). Returns
    {(entity, category, threat): (allowed_here, indicator, other entity)}.
    """
    skip = [*NOISE_CATEGORIES, "dns-proxy"]
    where, params = (period.where, period.params) if period else ("WHERE tenant = ?", [tenant])
    rows = con.execute(f"""
        WITH g AS ({GROUPED_LOGS} {where}),
        ind AS (
            SELECT entity, category, threat, action, source_address AS ioc FROM g WHERE inbound
            UNION ALL SELECT entity, category, threat, action, file_name FROM g WHERE category LIKE 'dns%'
            UNION ALL SELECT entity, category, threat, action, url_domain FROM g
            UNION ALL SELECT entity, category, threat, action, file_hash FROM g
        ),
        per_case AS (
            SELECT ioc, entity, category, threat,
                   bool_or(coalesce(action, '') IN ({', '.join('?' * len(ALLOWED_ACTIONS))})) AS allowed
            FROM ind
            WHERE coalesce(ioc, '') <> '' AND category NOT IN ({', '.join('?' * len(skip))})
            GROUP BY ALL
        )
        SELECT p.ioc, p.entity, p.category, p.threat, p.allowed, o.entity
        FROM per_case p JOIN per_case o
          ON o.ioc = p.ioc AND o.allowed <> p.allowed
         AND (o.entity, o.category, o.threat) <> (p.entity, p.category, p.threat)
        ORDER BY p.ioc, o.entity
    """, [*params, *ALLOWED_ACTIONS, *skip]).fetchall()
    links: dict[tuple, tuple[bool, str, str]] = {}
    for ioc, entity, category, threat, allowed, other in rows:
        links.setdefault((entity, category, threat), (allowed, ioc, other))
    return links


def escalate(tier: str, score: int, reason: str, link: tuple[bool, str, str] | None) -> tuple[str, int, str]:
    """Raise a case that shares an indicator with a case of the opposite outcome."""
    if not link:
        return tier, score, reason
    allowed_here, ioc, other = link
    target, why = (("P1", f"{ioc} was blocked for {other} but allowed here") if allowed_here
                   else ("P2", f"{ioc} was allowed for {other}"))
    if _RANK[target] < _RANK[tier]:
        tier, score = target, max(score, _FLOOR[target])
    return tier, score, f"{why}; {reason}"


def rebuild(con: duckdb.DuckDBPyConnection, tenant: str, now: datetime | None = None) -> None:
    """Recompute every case of a tenant from its logs, keeping existing case ids.

    `now` (naive UTC) is stored as the opening time of new cases."""
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    last_import = con.execute("SELECT max(id) FROM imports WHERE tenant = ?", [tenant]).fetchone()[0]
    rows = con.execute(f"""
        WITH g AS ({GROUPED_LOGS} WHERE tenant = ?),
        live AS (
            SELECT tenant, entity, category, threat, bool_or(inbound) AS inbound, count(*) AS n,
                   count(DISTINCT CAST(ts AS DATE)) AS days, min(ts) AS first_ts, max(ts) AS last_ts,
                   list(DISTINCT severity) FILTER (WHERE severity IS NOT NULL) AS sevs,
                   list(DISTINCT action) FILTER (WHERE coalesce(action, '') <> '') AS acts,
                   bool_or(subtype = ?) AS malware
            FROM g GROUP BY ALL)
        -- purged logs still count towards the case history (retention keeps 3 months of raw logs)
        SELECT l.entity, l.category, l.threat, l.inbound, l.n + coalesce(p.logs, 0), l.days,
               least(l.first_ts, coalesce(p.first_ts, l.first_ts)), l.last_ts, l.sevs, l.acts, l.malware
        FROM live l LEFT JOIN purged p USING (tenant, entity, category, threat)
    """, [tenant, MALWARE_SUBTYPE]).fetchall()
    links = linked_indicators(con, tenant)
    for entity, category, threat, inbound, count, days, first, last, sevs, acts, malware in rows:
        top = max(sevs or ["Informational"], key=lambda s: SEV_WEIGHT.get(s, 0))
        acts = acts or []
        tier, score, reason = classify(category=category, top_severity=top, actions=set(acts), inbound=inbound,
                                       malware=malware, count=count, days=days)
        tier, score, reason = escalate(tier, score, reason, links.get((entity, category, threat)))
        key = case_key(tenant, entity, category, threat)
        mitre, mitre_name = MITRE.get(category, ("", ""))
        existing = con.execute("SELECT id, status, verdict_log_count FROM cases WHERE case_key = ?", [key]).fetchone()
        status, verdict_count = (existing[1], existing[2]) if existing else ("new", None)
        shown_tier, shown_score, shown_reason = verdicts.effective(
            base_tier=tier, base_score=score, base_reason=reason, status=status, log_count=count,
            verdict_log_count=verdict_count)
        values = {"tenant": tenant, "entity": entity, "category": category, "threat": threat, "inbound": inbound,
                  "tier": shown_tier, "score": shown_score, "reason": shown_reason, "log_count": count,
                  "days": days, "top_severity": top, "actions": ",".join(sorted(acts)), "first_ts": first,
                  "last_ts": last, "mitre": mitre, "mitre_name": mitre_name,
                  "base_tier": tier, "base_score": score, "base_reason": reason}
        if existing:
            con.execute(f"UPDATE cases SET {', '.join(f'{k} = ?' for k in values)} WHERE id = ?",
                        [*values.values(), existing[0]])
        else:
            n = con.execute("SELECT nextval('case_seq')").fetchone()[0]
            values.update(id=f"CASE-{n:06d}", case_key=key, status="new", opened_at=now, opened_import=last_import)
            con.execute(f"INSERT INTO cases ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                        list(values.values()))


def case_ids_in(con, period) -> set[str]:
    """Ids of the cases that have logs inside `period` (tenant, dates, location)."""
    return {i for i, in con.execute(f"""
        WITH g AS ({GROUPED_LOGS} {period.where})
        SELECT DISTINCT c.id FROM g JOIN cases c
          ON c.tenant = g.tenant AND c.entity = g.entity AND c.category = g.category AND c.threat = g.threat
    """, period.params).fetchall()}


CASE_FIELDS = ["id", "tenant", "entity", "category", "threat", "inbound", "tier", "score", "reason", "log_count",
               "days", "top_severity", "actions", "first_ts", "last_ts", "mitre", "mitre_name", "status",
               "verdict_log_count"]


def _case_dict(row) -> dict:
    d = dict(zip(CASE_FIELDS, row))
    d["actions"] = d["actions"].split(",") if d["actions"] else []
    d.update(verdicts.follow_up(d["status"], d["log_count"], d.pop("verdict_log_count")))
    return d


def list_cases(con, tenant=None, tier=None, status=None, category=None, action=None, date_from=None, date_to=None,
               limit=1000) -> list[dict]:
    """Cases matching the filters; a period keeps cases with activity inside it."""
    where, params = [], []
    for clause, value in (("category = ?", category), ("list_contains(string_split(actions, ','), ?)", action),
                          ("CAST(last_ts AS DATE) >= CAST(? AS DATE)", date_from),
                          ("CAST(first_ts AS DATE) <= CAST(? AS DATE)", date_to)):
        if value:
            where.append(clause); params.append(value)
    if status == "open":
        where.append(f"status IN ({', '.join('?' * len(verdicts.OPEN))})"); params.extend(verdicts.OPEN)
    elif status:
        where.append("status = ?"); params.append(status)
    if tenant:
        where.append("tenant = ?"); params.append(tenant)
    if tier:
        where.append("tier = ?"); params.append(tier)
    sql = f"SELECT {', '.join(CASE_FIELDS)} FROM cases"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY score DESC, log_count DESC, id LIMIT ?"
    return [_case_dict(r) for r in con.execute(sql, params + [limit]).fetchall()]




def get_case(con, case_id: str) -> dict | None:
    row = con.execute(f"SELECT {', '.join(CASE_FIELDS)}, case_key FROM cases WHERE id = ?", [case_id]).fetchone()
    if not row:
        return None
    case = _case_dict(row[:-1])
    tenant, entity, category, threat = json.loads(row[-1])
    cur = con.execute(f"""
        WITH g AS ({GROUPED_LOGS} WHERE tenant = ?)
        SELECT * EXCLUDE (tenant, entity, category, threat, inbound, import_id, dedup_key)
        FROM g WHERE entity = ? AND category = ? AND threat = ?
        ORDER BY ts DESC LIMIT ?
    """, [tenant, entity, category, threat, EVIDENCE_LIMIT])
    cols = [d[0] for d in cur.description]
    evidence = [dict(zip(cols, r)) for r in cur.fetchall()]
    case["evidence"] = evidence
    case["events"] = verdicts.events(con, case_id)
    case["timeline"] = dict(con.execute(f"""
        WITH g AS ({GROUPED_LOGS} WHERE tenant = ?)
        SELECT strftime(CAST(ts AS DATE), '%Y-%m-%d'), count(*) FROM g
        WHERE entity = ? AND category = ? AND threat = ? GROUP BY 1 ORDER BY 1
    """, [tenant, entity, category, threat]).fetchall())
    is_dns = category.startswith("dns")
    case["packets"] = [{"time": e["time_generated"], "session_id": e["session_id"], **packets.decode(e["packet"])}
                       for e in evidence if e.get("packet")]
    case["iocs"] = _iocs(evidence, case["inbound"], is_dns)
    known = {(i["type"], i["value"]) for i in case["iocs"]}
    for p in case["packets"]:
        for i in p.get("iocs", []):
            if i["type"] in ("url", "ip", "domain") and (i["type"], i["value"]) not in known:
                known.add((i["type"], i["value"])); case["iocs"].append(i)
    order = {"url": 0, "domain": 1, "hash": 2, "ip": 3}  # most specific first; stable within a type
    case["iocs"].sort(key=lambda i: order.get(i["type"], 4))
    case["related"] = related_cases(con, case["id"], tenant, case["iocs"],
                                    None if category == "dns-proxy" else case["threat"])
    case["playbook"] = playbooks.for_case(category=category, inbound=case["inbound"],
                                          has_file=not is_dns and any(e.get("file_name") for e in evidence))
    return case


RELATED_IOCS = 20
RELATED_LIMIT = 20


SAME_THREAT = "same threat"


def related_cases(con, case_id: str, tenant: str, iocs: list[dict], threat: str | None = None) -> list[dict]:
    """Other cases of the tenant that share signals with this one: its IOCs and its threat signature.

    Cases sharing more signals come first; `shared` lists them ("same threat" for the signature)."""
    parts, params = [], []
    if threat:
        parts.append("SELECT entity, category, threat, ? AS ioc FROM g WHERE threat_name_firewall = ?")
        params += [SAME_THREAT, threat]
    for ioc in iocs[:RELATED_IOCS]:
        kind, value = ioc["type"], ioc["value"]
        if kind == "ip":
            cond, args = "(source_address = ? OR destination_address = ?)", [value, value]
        elif kind == "domain":
            cond, args = "(file_name = ? OR url_domain = ? OR starts_with(url_domain, ?))", [value, value, f"{value}/"]
        elif kind == "hash":
            cond, args = "file_hash = ?", [value]
        elif kind == "url":
            cond, args = "url_domain = ?", [value]
        else:
            continue
        parts.append(f"SELECT entity, category, threat, ? AS ioc FROM g WHERE {cond}")
        params += [value, *args]
    if not parts:
        return []
    rows = con.execute(f"""
        WITH g AS ({GROUPED_LOGS} WHERE tenant = ?), hits AS ({' UNION ALL '.join(parts)})
        SELECT c.id, c.entity, c.threat, c.tier, c.status, list(DISTINCT h.ioc ORDER BY h.ioc)
        FROM hits h JOIN cases c
          ON c.tenant = ? AND c.entity = h.entity AND c.category = h.category AND c.threat = h.threat
        WHERE c.id <> ?
        GROUP BY c.id, c.entity, c.threat, c.tier, c.status, c.score
        ORDER BY count(DISTINCT h.ioc) DESC, c.score DESC, c.id LIMIT {RELATED_LIMIT}
    """, [tenant, *params, tenant, case_id]).fetchall()
    return [{"id": i, "entity": e, "threat": t, "tier": tier, "status": st, "shared": shared}
            for i, e, t, tier, st, shared in rows]


def case_packets(con, case_id: str) -> list[str] | None:
    """Raw "Packet" values of every log of a case (None when the case does not exist)."""
    row = con.execute("SELECT case_key FROM cases WHERE id = ?", [case_id]).fetchone()
    if not row:
        return None
    tenant, entity, category, threat = json.loads(row[0])
    return [r[0] for r in con.execute(f"""
        WITH g AS ({GROUPED_LOGS} WHERE tenant = ?)
        SELECT packet FROM g WHERE entity = ? AND category = ? AND threat = ? AND coalesce(packet, '') <> ''
        ORDER BY ts
    """, [tenant, entity, category, threat]).fetchall()]


def _iocs(evidence: list[dict], inbound: bool, is_dns: bool) -> list[dict]:
    seen, out = set(), []

    def add(kind, value):
        if value and (kind, value) not in seen:
            seen.add((kind, value)); out.append({"type": kind, "value": value})

    for e in evidence:
        # DNS-security events put the queried domain in "File Name".
        add("domain", e.get("file_name") if is_dns else None)
        url = e.get("url_domain")
        add("url" if url and "/" in url else "domain", url)  # SLS "URL Domain" may hold a full URL
        add("hash", e.get("file_hash"))
        if inbound:
            if packets.routable(e.get("source_address")):
                add("ip", e["source_address"])
        elif packets.routable(e.get("destination_address")):
            add("ip", e["destination_address"])
    return out


GROUP_BY = ("entity", "threat")


def queue(con, tenant=None, tier=None, q=None, group_by="entity", **filters) -> list[dict]:
    """Cases grouped by user/host (or by threat, across users), worst group first. Filters as in list_cases.

    The group label is returned as "entity" whichever grouping is used."""
    cases = list_cases(con, tenant=tenant, tier=tier, limit=100000, **filters)
    if q:
        needle = q.lower()
        cases = [c for c in cases if needle in f"{c['id']} {c['entity']} {c['threat']} {c['category']}".lower()]
    groups: dict[str, dict] = {}
    for c in cases:
        key = c[group_by]
        g = groups.setdefault(key, {"entity": key, "cases": [], "max_score": 0, "log_count": 0})
        g["cases"].append(c)
        g["max_score"] = max(g["max_score"], c["score"])
        g["log_count"] += c["log_count"]
    out = sorted(groups.values(), key=lambda g: (-g["max_score"], -len(g["cases"]), g["entity"]))
    for g in out:
        g["tiers"] = sorted({c["tier"] for c in g["cases"]})
        g["categories"] = sorted({c["category"] for c in g["cases"]})
    return out[:QUEUE_LIMIT]
