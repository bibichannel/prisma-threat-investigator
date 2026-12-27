"""Case engine: groups logs into cases, scores them and assigns a tier.

A case is one (tenant, entity, category, threat) over all time. The entity is the
source user, normalised by the `pti_user` SQL macro (or the source IP when there is no
user); traffic from the internet is grouped by the internal target instead. All proxy/VPN-avoidance domains of one entity form one case.
"""
from __future__ import annotations

from datetime import datetime, timezone

import ipaddress
import json
import math
import re

import duckdb

from . import flow, followup, packets, playbooks, verdicts
from .domains import base_domain, host_of

SEV_WEIGHT = {"Critical": 40, "High": 30, "Medium": 15, "Low": 6, "Informational": 2}
P1_CATEGORIES = {"dns-c2", "botnet", "dns-malware", "cryptominer", "dns-phishing", "hacktool"}
P2_CATEGORIES = {"dns-proxy", "grayware", "dns-grayware", "ddns", "dns-ddns", "insecure-credentials", "brute-force",
                 "code-execution", "inline-cloud-exploit", "overflow", "info-leak", "pe"}
NOISE_CATEGORIES = {"dns-parked", "dns-benign", "dns-adtracking", "dns-new-domain", "protocol-anomaly"}
MALWARE_SUBTYPE = "wildfire-virus"
PROXY_THREAT = "Proxy/VPN avoidance (all domains)"
REPEAT_P2 = 50
EVIDENCE_LIMIT = 200  # newest logs shown on a case
IOC_LIMIT = 300  # per IOC type on a case
ENRICH_LIMIT = 50  # IOCs of one case looked up on demand or listed in a report: the busiest ones
TOP_DOMAINS = 10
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
                ELSE coalesce(pti_user(source_user), source_address) END AS entity,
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
    let_through = [a for a in flow.ALLOWED if a in actions]
    allowed = bool(let_through)
    high = top_severity in ("High", "Critical")
    reasons = []
    if allowed:
        reasons.append(f"traffic was allowed (action={', '.join(let_through)})")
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
                   bool_or(coalesce(action, '') IN ({', '.join('?' * len(flow.ALLOWED))})) AS allowed
            FROM ind
            WHERE coalesce(ioc, '') <> '' AND category NOT IN ({', '.join('?' * len(skip))})
            GROUP BY ALL
        )
        SELECT p.ioc, p.entity, p.category, p.threat, p.allowed, o.entity
        FROM per_case p JOIN per_case o
          ON o.ioc = p.ioc AND o.allowed <> p.allowed
         AND (o.entity, o.category, o.threat) <> (p.entity, p.category, p.threat)
        ORDER BY p.ioc, o.entity
    """, [*params, *flow.ALLOWED, *skip]).fetchall()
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
        -- purged logs still count towards the case history (see retention.py)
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


def _normal_entity(con, entity: str) -> str | None:
    """What a case entity saved before user names were normalised is called now (None: unchanged)."""
    if entity.startswith("Internet → ") or _is_ip(entity):
        return None
    new = con.execute("SELECT pti_user(?)", [entity]).fetchone()[0]
    if new is None:  # an "IP:port" Source User: those logs now belong to their source address
        row = con.execute("""SELECT source_address FROM logs WHERE source_user = ? AND coalesce(source_address, '') <> ''
                             GROUP BY 1 ORDER BY count(*) DESC, 1 LIMIT 1""", [entity]).fetchone()
        new = row[0] if row else None
    return new if new and new != entity else None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_entities(con) -> None:
    """Bring cases saved before user names were normalised in line with `pti_user`, in one transaction.

    Cases that now name the same account are merged into the oldest one: it keeps its id, takes the status of the
    case decided last when it was still new itself, and gets every note; saved reports point at it. Purged history
    is merged the same way."""
    stale = [(i, t, new, cat, thr) for i, t, e, cat, thr in con.execute(
        "SELECT id, tenant, entity, category, threat FROM cases ORDER BY id").fetchall()
        if (new := _normal_entity(con, e))]
    purged = [(t, e, new, cat, thr) for t, e, cat, thr in con.execute(
        "SELECT tenant, entity, category, threat FROM purged").fetchall() if (new := _normal_entity(con, e))]
    if not stale and not purged:
        return
    con.execute("BEGIN TRANSACTION")
    try:
        for case_id, tenant, entity, category, threat in stale:
            _rename_case(con, case_id, tenant, entity, category, threat)
        for tenant, old, new, category, threat in purged:
            con.execute("""
                INSERT INTO purged SELECT tenant, ?, category, threat, logs, first_ts FROM purged
                WHERE tenant = ? AND entity = ? AND category = ? AND threat = ?
                ON CONFLICT DO UPDATE SET logs = purged.logs + excluded.logs,
                                          first_ts = least(purged.first_ts, excluded.first_ts)
            """, [new, tenant, old, category, threat])
            con.execute("DELETE FROM purged WHERE tenant = ? AND entity = ? AND category = ? AND threat = ?",
                        [tenant, old, category, threat])
        for tenant in sorted({r[1] for r in stale} | {r[0] for r in purged}):
            rebuild(con, tenant)
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise


def _rename_case(con, case_id: str, tenant: str, entity: str, category: str, threat: str) -> None:
    key = case_key(tenant, entity, category, threat)
    twin = con.execute(
        "SELECT id FROM cases WHERE id <> ? AND (case_key = ? OR (tenant = ? AND entity = ? AND category = ? AND threat = ?))",
        [case_id, key, tenant, entity, category, threat]).fetchone()
    if not twin:
        con.execute("UPDATE cases SET entity = ?, case_key = ? WHERE id = ?", [entity, key, case_id])
        return
    keep, drop = sorted([twin[0], case_id])
    fields = "status, verdict_log_count, log_count"
    k_status, k_count, k_logs = con.execute(f"SELECT {fields} FROM cases WHERE id = ?", [keep]).fetchone()
    d_status, d_count, d_logs = con.execute(f"SELECT {fields} FROM cases WHERE id = ?", [drop]).fetchone()
    last = dict(con.execute("SELECT case_id, max(created_at) FROM case_events WHERE case_id IN (?, ?) GROUP BY 1",
                            [keep, drop]).fetchall())
    take_drop = d_status != "new" and (k_status == "new" or (last.get(drop) and (not last.get(keep)
                                                                                  or last[drop] > last[keep])))
    # the logs of the other case were already there when the verdict was given: they are not "new since"
    status, count = (d_status, d_count) if take_drop else (k_status, k_count)
    if count is not None:
        count += (k_logs if take_drop else d_logs) or 0
    con.execute("UPDATE case_events SET case_id = ? WHERE case_id = ?", [keep, drop])
    # follow-up actions chosen by hand move too; where both cases had one for an indicator, the kept case's wins
    con.execute("""DELETE FROM followups f WHERE case_id = ? AND EXISTS (SELECT 1 FROM followups k
                   WHERE k.case_id = ? AND k.kind = f.kind AND k.value = f.value)""", [drop, keep])
    con.execute("UPDATE followups SET case_id = ? WHERE case_id = ?", [keep, drop])
    con.execute("UPDATE ai_runs SET case_id = ? WHERE case_id = ?", [keep, drop])
    con.execute("DELETE FROM cases WHERE id = ?", [drop])
    con.execute("UPDATE cases SET entity = ?, case_key = ?, status = ?, verdict_log_count = ? WHERE id = ?",
                [entity, key, status, count, keep])
    from .findings import rename_case  # findings imports this module
    for rid, edits in con.execute("SELECT id, edits FROM reports WHERE edits LIKE ?", [f'%{drop}%']).fetchall():
        con.execute("UPDATE reports SET edits = ? WHERE id = ?", [json.dumps(rename_case(json.loads(edits), drop, keep)), rid])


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
    d["followup_action"] = followup.case_action(d)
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
    found = [_case_dict(r) for r in con.execute(sql, params + [limit]).fetchall()]
    # the case-level suggestion needs no indicator lookups; only cases the analyst changed by hand are worked out fully
    edited = followup.cases_with_overrides(con, [c["id"] for c in found])
    for c in found:
        if c["id"] in edited:
            c["followup_action"] = case_followup(con, c["id"])["action"]
    return found


def case_followup(con, case_id: str, case: dict | None = None) -> dict:
    """Follow-up rows of a case and its strongest action (see followup.rows)."""
    from .enrich import attach  # enrich imports this module
    row = con.execute(f"SELECT {', '.join(CASE_FIELDS)}, case_key FROM cases WHERE id = ?", [case_id]).fetchone()
    base = dict(zip(CASE_FIELDS, row[:-1]))
    base["actions"] = base["actions"].split(",") if base["actions"] else []
    tenant, entity, category, threat = json.loads(row[-1])
    iocs = case["iocs"] if case else case_iocs(con, case_id)
    return followup.rows(con, base, (tenant, entity, category, threat), attach(con, [dict(i) for i in iocs]))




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
    from .ai import accepted_result  # ai imports this module
    case["ai_result"] = accepted_result(con, case_id)
    case["timeline"] = dict(con.execute(f"""
        WITH g AS ({GROUPED_LOGS} WHERE tenant = ?)
        SELECT strftime(CAST(ts AS DATE), '%Y-%m-%d'), count(*) FROM g
        WHERE entity = ? AND category = ? AND threat = ? GROUP BY 1 ORDER BY 1
    """, [tenant, entity, category, threat]).fetchall())
    is_dns = category.startswith("dns")
    case["packets"] = [{"time": e["time_generated"], "session_id": e["session_id"], **packets.decode(e["packet"])}
                       for e in evidence if e.get("packet")]
    case_logs = (tenant, entity, category, threat)
    sites = groups_sites(category)
    case["iocs"], case["domains"] = _iocs(con, case_logs, case["inbound"], is_dns, sites)
    case["flow"], folder = flow.build(con.execute(f"""
        WITH g AS ({GROUPED_LOGS} WHERE tenant = ?)
        SELECT {', '.join(flow.KEYS)}, count(*)
        FROM g WHERE entity = ? AND category = ? AND threat = ? GROUP BY ALL
    """, list(case_logs)).fetchall(), is_dns, sites, case["inbound"])
    for e in evidence:
        e["flow"] = folder.fold(flow.path(e, is_dns, sites, case["inbound"]))
    flow.link_iocs(case["flow"], case["iocs"], sites)
    known = {(i["type"], i["value"]) for i in case["iocs"]}
    for p in case["packets"]:
        for i in p.get("iocs", []):
            if i["type"] in ("url", "ip", "domain") and (i["type"], i["value"]) not in known:
                known.add((i["type"], i["value"])); case["iocs"].append(i)
    order = {"url": 0, "domain": 1, "hash": 2, "ip": 3}  # most specific first; stable within a type
    case["iocs"].sort(key=lambda i: order.get(i["type"], 4))
    case["related"] = related_cases(con, case["id"], tenant, case["iocs"],
                                    None if category == "dns-proxy" else case["threat"])
    case["lookalike"] = lookalikes(con, tenant, case["id"]).get(case["id"])
    case["followup"] = case_followup(con, case["id"], case)
    case["followup_action"] = case["followup"]["action"]
    case["playbook"] = playbooks.for_case(category=category, inbound=case["inbound"],
                                          has_file=not is_dns and any(e.get("file_name") for e in evidence))
    return case


RELATED_IOCS = 20
RELATED_TOP = 20  # how many related cases the topology and the AI investigation use; the case lists all of them


SAME_THREAT = "same threat"


def ioc_match(kind: str, value: str) -> tuple[str, list] | None:
    """SQL condition (on GROUPED_LOGS rows) for the logs that carry an IOC, or None for a type that cannot be matched."""
    if kind == "ip":
        return "(source_address = ? OR destination_address = ?)", [value, value]
    if kind == "domain":
        hosts = ("lower(file_name)", "lower(split_part(url_domain, '/', 1))")  # the domain and its subdomains
        cond = "(" + " OR ".join(f"{h} = ? OR ends_with({h}, ?)" for h in hosts) + ")"
        return cond, [value.lower(), f".{value.lower()}"] * 2
    if kind == "hash":
        return "file_hash = ?", [value]
    if kind == "url":
        return "url_domain = ?", [value]
    return None


def related_cases(con, case_id: str, tenant: str, iocs: list[dict], threat: str | None = None) -> list[dict]:
    """Other cases of the tenant that share signals with this one: its IOCs and its threat signature.

    All of them are returned, so open cases stay reachable for a bulk status change however many are closed.
    Cases sharing more signals come first; `shared` lists them ("same threat" for the signature). `actions` (the
    firewall actions of the case) is not a signal: nearly every case shares one, so it only filters a bulk tick."""
    parts, params = [], []
    if threat:
        parts.append("SELECT entity, category, threat, ? AS ioc FROM g WHERE threat_name_firewall = ?")
        params += [SAME_THREAT, threat]
    for ioc in iocs[:RELATED_IOCS]:
        match = ioc_match(ioc["type"], ioc["value"])
        if not match:
            continue
        cond, args = match
        parts.append(f"SELECT entity, category, threat, ? AS ioc FROM g WHERE {cond}")
        params += [ioc["value"], *args]
    if not parts:
        return []
    rows = con.execute(f"""
        WITH g AS ({GROUPED_LOGS} WHERE tenant = ?), hits AS ({' UNION ALL '.join(parts)})
        SELECT c.id, c.entity, c.threat, c.tier, c.status, c.actions, list(DISTINCT h.ioc ORDER BY h.ioc)
        FROM hits h JOIN cases c
          ON c.tenant = ? AND c.entity = h.entity AND c.category = h.category AND c.threat = h.threat
        WHERE c.id <> ?
        GROUP BY c.id, c.entity, c.threat, c.tier, c.status, c.actions, c.score
        ORDER BY count(DISTINCT h.ioc) DESC, c.score DESC, c.id
    """, [tenant, *params, tenant, case_id]).fetchall()
    return [{"id": i, "entity": e, "threat": t, "tier": tier, "status": st,
             "actions": acts.split(",") if acts else [], "shared": shared}
            for i, e, t, tier, st, acts, shared in rows]


LOOKALIKE_MIN_SIGNALS = 2
# Verdicts an open case can look like: "not_a_threat" ones are offered as a one-click close; "threat" (a confirmed,
# resolved threat) flags the case and raises it to P1, since another user with the same indicators may be newly hit.
# Risk accepted is never a template: it is scoped to the host and the person who accepted it.
LOOKALIKE_KINDS = {**{s: "not_a_threat" for s in verdicts.NOT_A_THREAT}, "tp_resolved": "threat"}
THREAT_LOOKALIKE = "a confirmed threat"


# Every case (cs) of a tenant with its signals: the threat signature and the indicators in its logs. One row per case and
# signal; `k` is equal for two cases that share it. Parameters: tenant, SAME_THREAT, SAME_THREAT, tenant.
CASE_SIGNALS = f"""g AS ({GROUPED_LOGS} WHERE tenant = ?),
sig AS (
    SELECT DISTINCT entity, category, threat, ? AS signal FROM g WHERE category <> 'dns-proxy'
    UNION SELECT entity, category, threat, source_address FROM g WHERE inbound
    UNION SELECT entity, category, threat, destination_address FROM g WHERE NOT inbound AND category NOT LIKE 'dns%'
    UNION SELECT entity, category, threat, file_name FROM g WHERE category LIKE 'dns%'
    UNION SELECT entity, category, threat, url_domain FROM g
    UNION SELECT entity, category, threat, file_hash FROM g
),
-- the signature counts only between cases of the same threat; the other signals are values
keyed AS (
    SELECT entity, category, threat, signal,
           CASE WHEN signal = ? THEN 'threat:' || threat ELSE signal END AS k
    FROM sig WHERE coalesce(signal, '') <> ''
),
cs AS (
    SELECT c.id, c.status, k.signal, k.k FROM keyed k JOIN cases c
      ON c.tenant = ? AND c.entity = k.entity AND c.category = k.category AND c.threat = k.threat
)"""


SAME_AS = re.compile(r"Same as (CASE-\d+)")  # how the note of a case closed as a look-alike starts


def close_note(like: dict, ai_run: int | None, logs: int, actions: str) -> str:
    """The note of a case closed because it looks like another one: what the two share, and this case's own traffic.
    The analyst's reason is repeated (it holds for both). An AI reasoning is not: it tells the other case's story, with
    its user, times and counts, so the note points there instead."""
    shares = f"shares {', '.join(like['shared'])}" + (f" with {like['via']}, which was closed like it" if like["via"] else "")
    head = (f"Same as {like['id']}, {shares}. This case: {logs} log{'' if logs == 1 else 's'} "
            f"({', '.join(a for a in (actions or '').split(',') if a)}).")
    if like["note"] and ai_run is None and not SAME_AS.match(like["note"]):
        return f"{head} Reason: {like['note']}"
    return f"{head} Not investigated by itself, the reasoning is in {like['id']}."


def lookalikes(con, tenant: str, case_id: str | None = None) -> dict[str, dict]:
    """Open cases that share two or more signals with a case closed as false positive, benign or true positive.

    Signals are as for related cases: the threat signature and the indicators in the logs (attacking IP of inbound
    traffic, destination IP of other non-DNS traffic, queried domain, URL domain, file hash). One shared signal (often
    just the signature) is not enough. Returns, per open case id, the closed case it looks like: a confirmed threat
    first, then the one sharing most signals, then the latest verdict. When that one was itself closed as a look-alike,
    the original it refers to stands in for it, so the analyst always gets the case that holds the reason.
    {"id", "status", "kind", "note", "shared", "via", "close_note"}: `via` is the look-alike in between when the open
    case does not share two signals with the original itself (`shared` is then what it shares with that one)."""
    templates = list(LOOKALIKE_KINDS)
    only = "AND o.id = ?" if case_id else ""
    rows = con.execute(f"""
        WITH {CASE_SIGNALS},
        pairs AS (
            SELECT o.id AS open_id, d.id AS done_id, d.status, list(DISTINCT o.signal ORDER BY o.signal) AS shared
            FROM cs o JOIN cs d ON d.k = o.k AND d.id <> o.id
            WHERE o.status IN ({', '.join('?' * len(verdicts.OPEN))})
              AND d.status IN ({', '.join('?' * len(templates))}) {only}
            GROUP BY ALL HAVING count(DISTINCT o.k) >= ?
        )
        SELECT p.open_id, p.done_id, p.status, p.shared, o.log_count, o.actions,
               (SELECT max(e.id) FROM case_events e WHERE e.case_id = p.done_id) AS latest
        FROM pairs p JOIN cases o ON o.id = p.open_id
        ORDER BY p.open_id, p.status = 'tp_resolved' DESC, len(p.shared) DESC, latest DESC NULLS LAST, p.done_id
    """, [tenant, SAME_THREAT, SAME_THREAT, tenant, *verdicts.OPEN, *templates, *([case_id] if case_id else []),
          LOOKALIKE_MIN_SIGNALS]).fetchall()
    if not rows:
        return {}
    # per closed case: its verdict, its latest note, and the note given with the verdict (a later comment on a case
    # closed as a look-alike does not make it an original)
    closed = {cid: rest for cid, *rest in con.execute(f"""
        SELECT c.id, c.status, arg_max(e.note, e.id) FILTER (WHERE e.note IS NOT NULL),
               max_by(coalesce(e.ai_run, 0), e.id) FILTER (WHERE e.note IS NOT NULL),
               max_by(coalesce(e.note, ''), e.id) FILTER (WHERE e.status IS NOT NULL)
        FROM cases c LEFT JOIN case_events e ON e.case_id = c.id
        WHERE c.tenant = ? AND c.status IN ({', '.join('?' * len(templates))}) GROUP BY ALL
    """, [tenant, *templates]).fetchall()}
    shared_with = {(open_id, done_id): shared for open_id, done_id, _, shared, *_ in rows}
    out: dict[str, dict] = {}
    for open_id, done_id, status, shared, logs, actions, _ in rows:
        if open_id in out:
            continue
        origin = _original(closed, done_id)
        direct = shared_with.get((open_id, origin))
        _, note, ai_run, _ = closed[origin]
        like = {"id": origin, "status": status, "kind": LOOKALIKE_KINDS[status], "note": note,
                "shared": direct or shared, "via": None if direct else done_id}
        like["close_note"] = None if like["kind"] == "threat" else close_note(like, ai_run or None, logs, actions)
        out[open_id] = like
    return out


def _original(closed: dict, case_id: str) -> str:
    """The case a chain of look-alikes started from, as far as the verdicts along it still agree."""
    seen = {case_id}
    while True:
        status, _, _, given = closed[case_id]
        ref = SAME_AS.match(given or "")
        if not ref or ref[1] in seen or ref[1] not in closed or closed[ref[1]][0] != status:
            return case_id
        case_id = ref[1]
        seen.add(case_id)


def near_identical(con, tenant: str, case_ids: list[str]) -> dict[str, set[str]]:
    """For each of these cases, the others among them it shares two or more signals with: the rule of lookalikes(),
    between cases that are still open."""
    if len(case_ids) < 2:
        return {}
    marks = ", ".join("?" * len(case_ids))
    rows = con.execute(f"""
        WITH {CASE_SIGNALS}, mine AS (SELECT id, k FROM cs WHERE id IN ({marks}))
        SELECT a.id, b.id FROM mine a JOIN mine b ON a.k = b.k AND a.id <> b.id
        GROUP BY ALL HAVING count(DISTINCT a.k) >= ?
    """, [tenant, SAME_THREAT, SAME_THREAT, tenant, *case_ids, LOOKALIKE_MIN_SIGNALS]).fetchall()
    out: dict[str, set[str]] = {}
    for a, b in rows:
        out.setdefault(a, set()).add(b)
    return out


def flag_threat_lookalikes(con, tenant: str, likes: dict[str, dict] | None = None) -> None:
    """Raise every open case that looks like a resolved true positive to P1, with the reason first. Open cases flagged
    before are reset to their own tier first, so a withdrawn verdict also withdraws the flag. Run after each import
    and status change.

    Traffic from the internet that was always blocked keeps its tier: the rule looks for another victim of the same
    threat, and a scanner that tries many addresses in vain has none."""
    con.execute(f"""UPDATE cases SET tier = base_tier, score = base_score, reason = base_reason
                    WHERE tenant = ? AND status IN ({', '.join('?' * len(verdicts.OPEN))}) AND reason LIKE ?""",
                [tenant, *verdicts.OPEN, f"looks like %, {THREAT_LOOKALIKE}%"])
    likes = lookalikes(con, tenant) if likes is None else likes
    for cid, like in likes.items():
        if like["kind"] != "threat":
            continue
        why = f"looks like {like['id']}, {THREAT_LOOKALIKE} (shares {', '.join(like['shared'])})"
        con.execute("""UPDATE cases SET tier = 'P1', score = greatest(score, ?), reason = ? || '; ' || reason
                       WHERE id = ? AND (NOT inbound OR list_has_any(string_split(actions, ','), ?))""",
                    [_FLOOR["P1"], why, cid, list(flow.ALLOWED)])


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


def groups_sites(category: str) -> bool:
    """Whether a case lists the sites (base domains) it touched instead of every host. Only for proxy/VPN and noise:
    there hundreds of hosts of one service are one fact, while for a threat the exact host (a C2 subdomain on an
    otherwise clean site) is the indicator."""
    return category == "dns-proxy" or category in NOISE_CATEGORIES


def case_iocs(con, case_id: str) -> list[dict]:
    """IOCs of a case without the rest of the case details (for background enrichment)."""
    row = con.execute("SELECT case_key, inbound FROM cases WHERE id = ?", [case_id]).fetchone()
    if not row:
        return []
    tenant, entity, category, threat = json.loads(row[0])
    return _iocs(con, (tenant, entity, category, threat), row[1], category.startswith("dns"), groups_sites(category))[0]


def _iocs(con, case_logs: tuple, inbound: bool, is_dns: bool, sites: bool) -> tuple[list[dict], dict]:
    """IOCs over every log of the case (not only the evidence shown), busiest first, and a summary of its domains.

    With `sites`, domains are grouped by base domain: when a case touches several hosts of one site, the site is the
    IOC (`subdomains` counts the hosts), which keeps the list readable and enrichment cheap. Hosts under the
    customer's internal suffixes are never folded into a site, so an internal name cannot turn into a public base
    domain that would be sent to threat intel."""
    from .enrich import privacy  # enrich imports this module
    internal = privacy(con).internal_host
    rows = con.execute(f"""
        WITH g AS ({GROUPED_LOGS} WHERE tenant = ?),
        c AS (SELECT * FROM g WHERE entity = ? AND category = ? AND threat = ?)
        SELECT kind, value, count(*) AS n, max(ts) AS last FROM (
            -- DNS-security events put the queried domain in "File Name"
            SELECT 'domain' AS kind, file_name AS value, ts FROM c WHERE ?
            -- SLS "URL Domain" may hold a full URL
            UNION ALL SELECT CASE WHEN contains(url_domain, '/') THEN 'url' ELSE 'domain' END, url_domain, ts FROM c
            UNION ALL SELECT 'hash', file_hash, ts FROM c
            UNION ALL SELECT 'ip', CASE WHEN ? THEN source_address ELSE destination_address END, ts FROM c
        ) WHERE coalesce(value, '') <> ''
        GROUP BY ALL ORDER BY n DESC, last DESC, value
    """, [*case_logs, is_dns, inbound]).fetchall()
    out: dict[str, list[dict]] = {"url": [], "domain": [], "hash": [], "ip": []}
    by_site: dict[str, dict] = {}
    for kind, value, n, _last in rows:
        if kind == "domain":
            host = host_of(value) or value
            key = base_domain(host) if sites and not internal(host) else host
            site = by_site.setdefault(key or host, {"hosts": [], "logs": 0})
            if host not in site["hosts"]:
                site["hosts"].append(host)
            site["logs"] += n
        elif kind != "ip" or packets.routable(value):
            out[kind].append({"type": kind, "value": value, "logs": n})
    ranked = sorted(by_site.items(), key=lambda kv: (-kv[1]["logs"], kv[0]))
    for base, site in ranked:
        if len(site["hosts"]) == 1:
            out["domain"].append({"type": "domain", "value": site["hosts"][0], "logs": site["logs"]})
        else:
            out["domain"].append({"type": "domain", "value": base, "logs": site["logs"],
                                  "subdomains": len(site["hosts"]), "examples": site["hosts"][:5]})
    bases: dict[str, dict] = {}  # the summary always counts sites, whether or not the IOCs are grouped
    for _, site in ranked:
        b = bases.setdefault(base_domain(site["hosts"][0]) or site["hosts"][0], {"hosts": set(), "logs": 0})
        b["hosts"].update(site["hosts"])
        b["logs"] += site["logs"]
    top = sorted(bases.items(), key=lambda kv: (-kv[1]["logs"], kv[0]))[:TOP_DOMAINS]
    domains = {"distinct": sum(len(site["hosts"]) for site in by_site.values()), "base_distinct": len(bases),
               "top": [{"domain": b, "hosts": len(v["hosts"]), "logs": v["logs"]} for b, v in top]}
    # most specific first; busiest first within a type
    return [i for kind in ("url", "domain", "hash", "ip") for i in out[kind][:IOC_LIMIT]], domains


GROUP_BY = ("entity", "threat")


def _cases_with_logs_matching(con, needle: str, tenant: str | None) -> set[tuple]:
    """Cases with a log whose queried domain, URL, user or source/destination address contains `needle`."""
    like = "%" + re.sub(r"([\\%_])", r"\\\1", needle) + "%"
    where = "WHERE tenant = ?" if tenant else ""
    return set(con.execute(f"""
        WITH g AS ({GROUPED_LOGS} {where})
        SELECT DISTINCT tenant, entity, category, threat FROM g
        WHERE file_name ILIKE ? ESCAPE '\\' OR url_domain ILIKE ? ESCAPE '\\' OR source_user ILIKE ? ESCAPE '\\'
           OR source_address LIKE ? ESCAPE '\\' OR destination_address LIKE ? ESCAPE '\\'
    """, [*([tenant] if tenant else []), like, like, like, like, like]).fetchall())


def queue(con, tenant=None, tier=None, q=None, group_by="entity", lookalike=None, likes=None, only=None,
          **filters) -> list[dict]:
    """Cases grouped by user/host (or by threat, across users), worst group first. Filters as in list_cases;
    `lookalike` ("not_a_threat" or "threat") keeps only the open cases that look like a closed case of that kind
    (`likes`, as from lookalikes(), when the caller has them); `only` keeps the cases with these ids.

    The group label is returned as "entity" whichever grouping is used."""
    cases = list_cases(con, tenant=tenant, tier=tier, limit=100000, **filters)
    if only is not None:
        cases = [c for c in cases if c["id"] in only]
    if likes is None:
        likes = lookalikes(con, tenant) if tenant else {}
    for c in cases:
        c["lookalike"] = likes.get(c["id"])
    if lookalike:
        cases = [c for c in cases if c["lookalike"] and c["lookalike"]["kind"] == lookalike]
    if q:
        needle = q.strip().lower()
        hits = _cases_with_logs_matching(con, needle, tenant)
        cases = [c for c in cases if needle in f"{c['id']} {c['entity']} {c['threat']} {c['category']}".lower()
                 or (c["tenant"], c["entity"], c["category"], c["threat"]) in hits]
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
