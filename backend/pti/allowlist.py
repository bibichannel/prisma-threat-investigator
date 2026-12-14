"""Allowlist rules: combinations of signals the analyst has checked and found harmless (this threat signature on
this business site, this scanner the customer runs, this known file).

A rule combines signals (threat, category, user, domain, URL, IP, hash) and a log is explained only when it matches
all of them. Adding a rule closes, as false positive, every open case of the tenant whose logs are all explained by the
allowlist and that the new entry touches. After each import the allowlist is applied again, so new cases for the
same indicator are closed automatically. Removing an entry does not reopen cases.
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime

from . import verdicts
from .cases import GROUPED_LOGS

# Signals a rule can combine; a log is explained by a rule only when it matches every signal in it.
SIGNALS = ("threat", "category", "user", "domain", "url", "ip", "hash")
# Signals that say who or what was involved; threat and category only say which signature fired.
_SPECIFIC = {"user", "domain", "url", "ip", "hash"}
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?=[a-z0-9-]*[a-z])[a-z0-9-]{2,63}$")
_HASH = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$")
PREVIEW_LIMIT = 200


class InvalidEntry(ValueError):
    pass


def _one(signal: str, value: str) -> str:
    v = (value or "").strip()
    if signal not in SIGNALS:
        raise InvalidEntry(f"unknown signal {signal!r}; use {', '.join(SIGNALS)}")
    if signal in ("threat", "category", "user"):
        return v
    if signal == "ip":
        try:
            return str(ipaddress.ip_address(v))
        except ValueError as e:
            raise InvalidEntry(f"{v!r} is not an IP address") from e
    v = v.lower()
    if signal == "domain":
        v = v.rstrip(".")
        if not _DOMAIN.match(v):
            raise InvalidEntry(f"{v!r} is not a domain name")
    elif signal == "url":
        v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v)  # SLS logs URLs without the scheme
    elif signal == "hash" and not _HASH.match(v):
        raise InvalidEntry("a file hash is 32, 40 or 64 hex characters (MD5, SHA-1, SHA-256)")
    return v


def normalise(conditions: dict) -> dict:
    """Validated signals in a fixed order. A rule needs two signals (one indicator alone is too broad to close
    cases on), except a file hash, which identifies one file."""
    out = {k: _one(k, v) for k, v in (conditions or {}).items() if (v or "").strip()}
    if not out:
        raise InvalidEntry("give at least two signals, e.g. threat and domain")
    if len(out) < 2 and set(out) != {"hash"}:
        raise InvalidEntry("one signal is not enough to close cases: add another, e.g. the threat name or user")
    if not _SPECIFIC & set(out):
        raise InvalidEntry("add an indicator (domain, URL, IP, file hash) or a user: threat and category alone "
                           "would close the signature for everyone")
    return {k: out[k] for k in SIGNALS if k in out}


def _condition(signal: str, value: str) -> tuple[str, list]:
    """SQL condition on a grouped log row that is true when the row matches one signal."""
    if signal == "threat":
        return "(threat_name_firewall = ?)", [value]
    if signal == "category":
        return "(threat_category = ?)", [value]
    if signal == "user":
        return "(entity = coalesce(pti_user(?), lower(?)))", [value, value]  # any spelling of the account
    if signal == "domain":  # the domain itself and its subdomains, in DNS queries (File Name) and URLs
        hosts = ("lower(file_name)", "lower(split_part(url_domain, '/', 1))")
        sql = " OR ".join(f"({h} = ? OR ends_with({h}, ?))" for h in hosts)
        return f"({sql})", [value, "." + value] * 2
    if signal == "url":  # a bare host matches the host; otherwise the URL itself or anything below its path
        if "/" not in value:
            return "(lower(split_part(url_domain, '/', 1)) = ?)", [value]
        if value.endswith(("/", "?")):
            return "(starts_with(lower(url_domain), ?))", [value]
        return ("(lower(url_domain) = ? OR starts_with(lower(url_domain), ?) OR starts_with(lower(url_domain), ?))",
                [value, value + "/", value + "?"])
    if signal == "ip":
        return "(source_address = ? OR destination_address = ?)", [value, value]
    return "(lower(file_hash) = ?)", [value]


def _rule(conditions: dict) -> tuple[str, list]:
    parts = [_condition(k, v) for k, v in conditions.items()]
    return "(" + " AND ".join(sql for sql, _ in parts) + ")", [p for _, ps in parts for p in ps]


def _covered(con, tenant: str, rules: list[dict], touching: dict) -> list[tuple[str, str]]:
    """Open cases of the tenant whose logs all match some rule and at least one log matches `touching`."""
    if not rules:
        return []
    parts = [_rule(r) for r in rules]
    any_sql = " OR ".join(sql for sql, _ in parts)
    any_params = [p for _, ps in parts for p in ps]
    touch_sql, touch_params = _rule(touching)
    return con.execute(f"""
        WITH g AS ({GROUPED_LOGS} WHERE tenant = ?),
        m AS (SELECT entity, category, threat, bool_and(coalesce({any_sql}, false)) AS covered,
                     bool_or(coalesce({touch_sql}, false)) AS touched
              FROM g GROUP BY ALL)
        SELECT c.id, c.entity FROM m JOIN cases c
          ON c.tenant = ? AND c.entity = m.entity AND c.category = m.category AND c.threat = m.threat
        WHERE m.covered AND m.touched AND c.status IN ({', '.join('?' * len(verdicts.OPEN))})
        ORDER BY c.score DESC, c.id
    """, [tenant, *any_params, *touch_params, tenant, *verdicts.OPEN]).fetchall()


def entries(con, tenant: str) -> list[dict]:
    rows = con.execute("""SELECT id, conditions, note, created_at, created_by FROM allowlist
                          WHERE tenant = ? ORDER BY id""", [tenant]).fetchall()
    return [{"id": i, "conditions": json.loads(c), "note": n or "", "created_at": at.isoformat(), "created_by": by}
            for i, c, n, at, by in rows]


def describe(conditions: dict) -> str:
    return " and ".join(f"{k} {v}" for k, v in conditions.items())


def preview(con, tenant: str, conditions: dict) -> dict:
    rule = normalise(conditions)
    found = _covered(con, tenant, [*(e["conditions"] for e in entries(con, tenant)), rule], rule)
    ids = [i for i, _ in found]
    detail = {c["id"]: c for c in _cases(con, ids[:PREVIEW_LIMIT])}
    return {"conditions": rule, "closes": len(found),
            "cases": [detail[i] for i in ids[:PREVIEW_LIMIT] if i in detail]}


def _cases(con, ids: list[str]) -> list[dict]:
    if not ids:
        return []
    rows = con.execute(f"""SELECT id, entity, threat, tier, status FROM cases WHERE id IN ({', '.join('?' * len(ids))})""",
                       ids).fetchall()
    return [{"id": i, "entity": e, "threat": t, "tier": tier, "status": s} for i, e, t, tier, s in rows]


def _note(entry: dict, automatic: bool) -> str:
    text = f"Allowlisted ({describe(entry['conditions'])})"
    if automatic:
        text += " (applied on import)"
    return text + (f": {entry['note']}" if entry.get("note") else "")


def add(con, tenant: str, conditions: dict, note: str | None, by: str, now: datetime) -> dict:
    rule = normalise(conditions)
    stored = json.dumps(rule)
    note = (note or "").strip()
    existing = con.execute("SELECT id FROM allowlist WHERE tenant = ? AND conditions = ?", [tenant, stored]).fetchone()
    if existing:
        eid = existing[0]
        if note:
            con.execute("UPDATE allowlist SET note = ? WHERE id = ?", [note, eid])
        else:
            note = con.execute("SELECT note FROM allowlist WHERE id = ?", [eid]).fetchone()[0] or ""
    else:
        eid = con.execute("""INSERT INTO allowlist (tenant, conditions, note, created_at, created_by)
                             VALUES (?, ?, ?, ?, ?) RETURNING id""", [tenant, stored, note, now, by]).fetchone()[0]
    entry = {"id": eid, "conditions": rule, "note": note}
    ids = [i for i, _ in _covered(con, tenant, [e["conditions"] for e in entries(con, tenant)], rule)]
    closed = verdicts.set_status(con, ids, "false_positive", _note(entry, False), now) if ids else 0
    return {**entry, "closed": closed}


def remove(con, entry_id: int) -> bool:
    found = con.execute("SELECT 1 FROM allowlist WHERE id = ?", [entry_id]).fetchone()
    con.execute("DELETE FROM allowlist WHERE id = ?", [entry_id])
    return found is not None


def apply_all(con, tenant: str, now: datetime) -> int:
    """After an import: close open cases explained by the allowlist. Returns how many were closed."""
    current = entries(con, tenant)
    rules = [e["conditions"] for e in current]
    closed = 0
    for entry in current:
        ids = [i for i, _ in _covered(con, tenant, rules, entry["conditions"])]
        if ids:
            closed += verdicts.set_status(con, ids, "false_positive", _note(entry, True), now)
    return closed
