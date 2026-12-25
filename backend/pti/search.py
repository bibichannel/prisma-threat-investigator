"""Global search over raw logs and cases: one box for IPs, domains, hashes, case IDs and text."""
from __future__ import annotations

import ipaddress
import re

from .cases import CASE_FIELDS, GROUPED_LOGS, _case_dict

LOG_LIMIT = 200
CASE_LIMIT = 100
_CASE_ID = re.compile(r"^case-\d+$", re.I)
_HASH = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$", re.I)
_DOMAIN = re.compile(r"^(?=.{3,253}$)([a-z0-9-]+\.)+[a-z0-9-]{2,}$", re.I)
LOG_COLUMNS = ["tenant", "time_generated", "severity", "threat_name_firewall", "threat_category", "source_user",
               "source_address", "destination_address", "destination_port", "file_name", "url_domain", "file_hash",
               "action", "rule", "application"]


class InvalidQuery(ValueError):
    pass


def kind_of(q: str) -> str:
    if _CASE_ID.match(q):
        return "case"
    try:
        ipaddress.ip_address(q)
        return "ip"
    except ValueError:
        pass
    if _HASH.match(q):
        return "hash"
    if _DOMAIN.match(q):
        return "domain"
    return "text"


def _log_match(kind: str, q: str) -> tuple[str, list]:
    if kind == "ip":
        return "(source_address = ? OR destination_address = ? OR payload_text LIKE ?)", [q, q, f"%{q}%"]
    if kind == "hash":
        return "lower(file_hash) = lower(?)", [q]
    like = f"%{q}%"
    if kind == "domain":
        return "(file_name ILIKE ? OR url_domain ILIKE ? OR payload_text ILIKE ?)", [like, like, like]
    fields = ["source_user", "threat_name_firewall", "file_name", "url_domain", "payload_text"]
    return "(" + " OR ".join(f"{f} ILIKE ?" for f in fields) + ")", [like] * len(fields)


def _deleted_logs_match(kind: str, q: str) -> tuple[str, list]:
    """What a case itself keeps once retention deleted its logs: id, user/host (or target address), threat name."""
    if kind == "case":
        return "c.id = upper(?)", [q]
    if kind == "ip":
        return "c.entity IN (?, 'Internet → ' || ?)", [q, q]
    if kind == "hash":
        return "false", []
    return "(contains(lower(c.entity), lower(?)) OR contains(lower(c.threat), lower(?)))", [q, q]


def _cases_with_deleted_logs(kind, q, *, tenant, date_from, date_to, tier, action, category) -> tuple[str, list]:
    """SQL for the ids of cases that lost logs to retention and match by what they keep; a period keeps the cases
    active inside it."""
    cond, params = _deleted_logs_match(kind, q)
    where = [cond]
    for clause, value in (("c.tenant = ?", tenant), ("CAST(c.last_ts AS DATE) >= CAST(? AS DATE)", date_from),
                          ("CAST(c.first_ts AS DATE) <= CAST(? AS DATE)", date_to), ("c.tier = ?", tier),
                          ("list_contains(string_split(c.actions, ','), ?)", action), ("c.category = ?", category)):
        if value:
            where.append(clause); params.append(value)
    return f"""SELECT c.id FROM cases c JOIN purged USING (tenant, entity, category, threat)
               WHERE {' AND '.join(where)}""", params


def search(con, q: str, *, tenant=None, date_from=None, date_to=None, tier=None, action=None, category=None) -> dict:
    q = (q or "").strip()
    if not q:
        raise InvalidQuery("Type something to search for")
    kind = kind_of(q)
    where, params = [], []
    if kind == "case":
        where.append("c.id = upper(?)"); params.append(q)
    else:
        cond, p = _log_match(kind, q)
        where.append(cond); params += p
    for clause, value in (("g.tenant = ?", tenant), ("CAST(g.ts AS DATE) >= CAST(? AS DATE)", date_from),
                          ("CAST(g.ts AS DATE) <= CAST(? AS DATE)", date_to), ("c.tier = ?", tier),
                          ("g.action = ?", action), ("g.category = ?", category)):
        if value:
            where.append(clause); params.append(value)
    base = f"""
        WITH g AS ({GROUPED_LOGS})
        SELECT g.*, c.id AS case_id FROM g JOIN cases c
          ON c.tenant = g.tenant AND c.entity = g.entity AND c.category = g.category AND c.threat = g.threat
        WHERE {' AND '.join(where)}
    """
    total = con.execute(f"SELECT count(*) FROM ({base})", params).fetchone()[0]
    cur = con.execute(f"SELECT {', '.join(LOG_COLUMNS)}, case_id FROM ({base}) ORDER BY ts DESC LIMIT ?",
                      params + [LOG_LIMIT])
    logs = [dict(zip([*LOG_COLUMNS, "case_id"], r)) for r in cur.fetchall()]
    deleted, deleted_params = _cases_with_deleted_logs(kind, q, tenant=tenant, date_from=date_from, date_to=date_to,
                                                       tier=tier, action=action, category=category)
    case_rows = con.execute(f"""
        SELECT {', '.join(CASE_FIELDS)} FROM cases
        WHERE id IN (SELECT DISTINCT case_id FROM ({base})) OR id IN ({deleted})
        ORDER BY score DESC, log_count DESC, id LIMIT ?
    """, params + deleted_params + [CASE_LIMIT]).fetchall()
    return {"query": q, "kind": kind, "total_logs": total, "logs": logs,
            "cases": [_case_dict(r) for r in case_rows]}
