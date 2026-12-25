"""The Insights page: one month against the months before it.

Charts (`measures`), locations and countries count the same days of every month, so a month in progress compares
fairly. `track` counts whole earlier months: what was seen on 25 October is not new on 3 November.

Low-value categories, proxy/VPN lookups and invalid requests to the proxy are noise here: a few users produce most
of the logs that way. High/Critical events that were let through always count, whatever their category.
"""
from __future__ import annotations

import calendar
import re
from datetime import date

from . import gaps, retention
from .cases import GROUPED_LOGS, NOISE_CATEGORIES, SEV_WEIGHT
from .flow import ALLOWED
from .insights import _is_country
from .period import InvalidPeriod, Period

MAX_MONTHS = 24
TRACK_PER_STATUS = 10  # rows per kind (user, domain, threat) and status
PLACES = 8
HIGH = ("High", "Critical")
KIND_ORDER = ("threat", "user", "domain")
STATUS_ORDER = ("new", "back", "every", "repeat", "gone", "not_yet", None)
DOMAIN_KINDS = {"dns-malware": "Malware domain", "dns-c2": "Command-and-control domain", "dns-phishing": "Phishing domain",
                "dns-grayware": "Grayware domain", "dns-ddns": "Dynamic DNS domain"}


def _in(values) -> str:
    return ", ".join(f"'{v}'" for v in values)


_LET_THROUGH = f"coalesce(action, '') IN ({_in(ALLOWED)})"
_HIGH_ALLOWED = f"(coalesce(severity, '') IN ({_in(HIGH)}) AND {_LET_THROUGH})"
# A DNS category on inbound traffic is an invalid request to the proxy (see reports.INVALID_PROXY).
_NOISE = (f"((coalesce(category, '') IN ({_in((*sorted(NOISE_CATEGORIES), 'dns-proxy'))}) "
          f"OR (coalesce(inbound, false) AND coalesce(category, '') LIKE 'dns%')) AND NOT {_HIGH_ALLOWED})")


def _shift(month: str, by: int) -> str:
    y, m = map(int, month.split("-"))
    n = y * 12 + m - 1 + by
    return f"{n // 12:04d}-{n % 12 + 1:02d}"


def _length(month: str) -> int:
    return calendar.monthrange(*map(int, month.split("-")))[1]


def _name(month: str) -> str:
    return calendar.month_name[int(month[5:])]


def _logs(period: Period) -> str:
    """The period's logs with their month and case. Tiers are the ones before any verdict: closing the cases of an
    earlier month as false positives must not make that month look better than the current one."""
    return f"""
        WITH g AS ({GROUPED_LOGS} {period.where})
        SELECT g.* EXCLUDE (tenant), strftime(g.ts, '%Y-%m') AS month, c.id AS case_id, coalesce(c.base_tier, c.tier) AS tier
        FROM g JOIN cases c
          ON c.tenant = g.tenant AND c.entity = g.entity AND c.category = g.category AND c.threat = g.threat
    """


def compare(con, tenant: str, month: str, months: int = 6, location: str | None = None) -> dict:
    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", month or ""):
        raise InvalidPeriod("month must look like 2026-11")
    if not 1 <= months <= MAX_MONTHS:
        raise InvalidPeriod(f"months must be between 1 and {MAX_MONTHS}")
    listed, days = _months(con, tenant, month, months)
    if not listed:
        return {"month": month, "months": [], "days": None, "noise": 0, "measures": [], "track": {"rows": [], "totals": {}},
                "fixes": [], "locations": [], "countries": []}
    keys = [m["month"] for m in listed]
    period = Period(tenant, f"{keys[0]}-01", f"{month}-{_length(month)}", location)
    comparable = [m["month"] for m in listed if m["state"] == "ok"]
    previous = keys[-2] if len(keys) > 1 and keys[-2] in comparable else None
    same_days = f"day(ts) <= {days or 31}"
    measures, noise = _measures(con, period, keys, comparable, previous, same_days)
    return {"month": month, "months": listed, "days": days, "noise": noise, "measures": measures,
            "track": _track(con, period, listed, in_progress=days is not None),
            "fixes": _fixes(con, tenant, listed, location),
            **_places(con, period, month, previous, same_days)}


def _months(con, tenant: str, month: str, months: int) -> tuple[list[dict], int | None]:
    """The months to show, from the first one with logs, and how many days of each to compare when the chosen month
    is the newest and its logs stop early. A month is `missing` without logs, and `incomplete` when the retention
    window starts inside it."""
    seen = dict(con.execute("""SELECT strftime(ts, '%Y-%m') AS m, max(ts) FROM logs
                               WHERE tenant = ? AND ts IS NOT NULL GROUP BY m""", [tenant]).fetchall())
    if month not in seen:
        return [], None
    wanted = [_shift(month, -i) for i in range(months - 1, -1, -1)]
    wanted = wanted[next(i for i, m in enumerate(wanted) if m in seen):]
    edge = retention.cutoff(con, tenant)

    def state(m: str) -> str:
        if m not in seen:
            return "missing"
        cut = edge is not None and edge.strftime("%Y-%m") == m and edge.date() > date.fromisoformat(f"{m}-01")
        return "incomplete" if cut and m != month else "ok"

    stop = seen[month].day
    in_progress = month == max(seen) and stop < _length(month)
    return [{"month": m, "state": state(m)} for m in wanted], stop if in_progress else None


# ---- figures per month ----------------------------------------------------------------------------

def _measures(con, period: Period, keys: list[str], comparable: list[str], previous: str | None,
              same_days: str) -> tuple[list[dict], int]:
    rows = {m: rest for m, *rest in con.execute(f"""
        SELECT month, count(*) FILTER (WHERE {_HIGH_ALLOWED}),
               count(*) FILTER (WHERE {_LET_THROUGH} AND NOT {_NOISE} AND NOT {_HIGH_ALLOWED}),
               count(DISTINCT case_id) FILTER (WHERE tier = 'P1'),
               count(DISTINCT entity) FILTER (WHERE tier IN ('P1', 'P2')),
               count(*) FILTER (WHERE {_NOISE})
        FROM ({_logs(period)}) WHERE {same_days} GROUP BY month""", period.params).fetchall()}
    empty = [0] * 5
    out = []
    for i, (id_, label) in enumerate([("high_allowed", "High/Critical let through"),
                                      ("other_allowed", "Other threats let through"),
                                      ("p1_cases", "P1 cases"), ("users", "Users/hosts with a P1 or P2 case")]):
        values = [rows.get(m, empty)[i] if m in comparable else None for m in keys]
        change = values[-1] - rows.get(previous, empty)[i] if previous else None
        out.append({"id": id_, "label": label, "values": values, "change": change, "note": _note(keys, values)})
    if previous:
        both = con.execute(f"""
            SELECT count(*) FROM (SELECT entity FROM ({_logs(period)})
                WHERE {same_days} AND tier IN ('P1', 'P2') AND month IN (?, ?)
                GROUP BY entity HAVING count(DISTINCT month) = 2)""", [*period.params, previous, keys[-1]]).fetchone()[0]
        out[-1]["note"] = f"{both:,} of them also had one in {_name(previous)}"
    return out, rows.get(keys[-1], empty)[4]


def _note(keys: list[str], values: list[int | None]) -> str | None:
    """What the last value means next to the months before it: a run, an extreme or the usual level."""
    known = [v for v in values if v is not None]
    if len(known) < 3:
        return None
    for word, runs in (("Up", lambda a, b: a < b), ("Down", lambda a, b: a > b)):
        start = len(values) - 1
        while start and values[start - 1] is not None and runs(values[start - 1], values[start]):
            start -= 1
        if len(values) - start >= 3:
            return f"{word} every month since {_name(keys[start])}"
    now, before = known[-1], known[:-1]
    if now > max(before):
        return f"Highest of the {len(known)} months"
    if now < min(before):
        return f"Lowest of the {len(known)} months"
    return f"Average of the months before: {round(sum(before) / len(before)):,}"


# ---- users, domains and threats over the months ------------------------------------------------------

def _track(con, period: Period, listed: list[dict], in_progress: bool) -> dict:
    """Users with a P1/P2 case (events), malicious domains (users who looked them up) and other threats (events)."""
    keys = [m["month"] for m in listed]
    present = [m["month"] for m in listed if m["state"] != "missing"]
    found: dict[tuple[str, str], dict[str, dict]] = {}

    def add(kind, name, month, count, let_through, tier, severity, category, inbound, threat, member=None):
        cell = found.setdefault((kind, name), {}).setdefault(month, {
            "events": 0, "let_through": 0, "members": set(), "tier": "P3", "severity": "Informational",
            "main": {}, "inbound": True, "domains": set()})
        cell["events"] += count
        cell["let_through"] += let_through
        cell["tier"] = min(cell["tier"], tier)
        cell["severity"] = max(cell["severity"], severity, key=lambda s: SEV_WEIGHT.get(s, -1))
        cell["inbound"] = cell["inbound"] and inbound
        cell["main"][(category, threat)] = cell["main"].get((category, threat), 0) + count
        if member:
            cell["members"].add(member)

    for m, entity, inbound, category, threat, domain, severity, tier, n, let_through in con.execute(f"""
            SELECT month, entity, coalesce(inbound, false), coalesce(category, ''), coalesce(threat, ''),
                   CASE WHEN category LIKE 'dns%' AND category <> 'dns-proxy' THEN lower(file_name) END,
                   coalesce(severity, 'Informational'), tier, count(*), count(*) FILTER (WHERE {_LET_THROUGH})
            FROM ({_logs(period)}) WHERE NOT {_NOISE} OR (category = 'dns-proxy' AND NOT inbound)
            GROUP BY ALL""", period.params).fetchall():
        about = (m, n, let_through, tier, severity, category, inbound, threat)
        if tier in ("P1", "P2") and not inbound and entity:
            add("user", entity, *about)
            if domain:
                found[("user", entity)][m]["domains"].add(domain)
        if domain and tier in ("P1", "P2"):
            add("domain", domain, *about, member=entity)
        elif threat and not category.startswith("dns"):
            add("threat", threat, *about)

    rows, totals = [], {}
    for (kind, name), cells in found.items():
        counts = [_count(kind, cells.get(m)) if m in present else None for m in keys]
        status, streak = _status([m in cells for m in present], in_progress)
        if status == "old":
            continue
        totals[kind] = totals.get(kind, 0) + 1
        latest = cells[max(cells)]
        rows.append({"kind": kind, "name": name, "what": _what(kind, latest), "tier": latest["tier"], "counts": counts,
                     "status": status, "streak": streak, "_rank": _rank(kind, latest)})
    rows.sort(key=lambda r: (STATUS_ORDER.index(r["status"]), KIND_ORDER.index(r["kind"]), r["_rank"], r["name"]))
    kept, used = [], {}
    for r in rows:
        group = (r["kind"], r["status"])
        used[group] = used.get(group, 0) + 1
        if used[group] <= TRACK_PER_STATUS:
            kept.append({k: v for k, v in r.items() if k != "_rank"})
    return {"rows": kept, "totals": totals}


def _count(kind: str, cell: dict | None) -> int:
    if cell is None:
        return 0
    return len(cell["members"]) if kind == "domain" else cell["events"]


def _rank(kind: str, cell: dict) -> tuple:
    """The order inside a status, most urgent first."""
    if kind == "threat":
        high = cell["severity"] in HIGH and cell["let_through"] > 0
        return (not high, -cell["let_through"], -cell["events"])
    return (cell["tier"], -_count(kind, cell), -cell["events"])


def _status(seen: list[bool], in_progress: bool) -> tuple[str | None, int]:
    """How something behaves over the months that have logs, and for how many months in a row it has been there."""
    streak = next((i for i, s in enumerate(reversed(seen)) if not s), len(seen))
    if len(seen) == 1:
        return None, streak
    if seen[-1]:
        if all(seen):
            return "every", streak
        if streak > 1:
            return "repeat", streak
        return ("back" if any(seen[:-1]) else "new"), streak
    if seen[-2]:
        return ("not_yet" if in_progress else "gone"), 0
    return "old", 0


def _what(kind: str, cell: dict) -> str:
    category, threat = max(cell["main"].items(), key=lambda kv: (kv[1], kv[0]))[0]
    if kind == "domain":
        return DOMAIN_KINDS.get(category, "Malicious domain")
    let_through = f"{cell['let_through']:,} let through" if cell["let_through"] else "all stopped"
    if kind == "threat":
        return ", ".join([cell["severity"], *(["from the internet"] if cell["inbound"] else []), let_through])
    if category == "dns-proxy":
        return "Proxy/VPN lookups"
    if len(cell["domains"]) > 1:
        return f"{len(cell['domains'])} malicious domains"
    return f"{threat}, {let_through}"


# ---- fixes, places --------------------------------------------------------------------------------

def _fixes(con, tenant: str, listed: list[dict], location: str | None) -> list[dict]:
    """The policy gaps of the chosen month, the one that stops the most serious traffic first, with the number of
    months in a row (among those with logs) that had the gap."""
    def found(month: str, reduction: bool = False) -> list[dict]:
        return gaps.detect(con, tenant, f"{month}-01", f"{month}-{_length(month)}", location, reduction=reduction)

    now = found(listed[-1]["month"], reduction=True)
    open_for, still = {g["id"]: 1 for g in now}, {g["id"] for g in now}
    for m in reversed(listed[:-1]):
        if not still:
            break
        if m["state"] == "missing":
            continue
        still &= {g["id"] for g in found(m["month"])}
        for id_ in still:
            open_for[id_] += 1
    now.sort(key=lambda g: tuple(-g["reduction"][k] for k in ("high_allowed", "allowed", "events")))
    return [{**g, "fix": gaps.FIX[g["id"]], "months_open": open_for[g["id"]]} for g in now]


def _places(con, period: Period, month: str, previous: str | None, same_days: str) -> dict:
    """Threats let through per Prisma Access location, and attacks from the internet per source country."""
    def rows(column: str, condition: str) -> list[tuple]:
        return con.execute(f"""
            SELECT {column}, count(*) FILTER (WHERE month = ? AND {condition}),
                   count(*) FILTER (WHERE month = ? AND {condition})
            FROM ({_logs(period)}) WHERE {same_days} AND month IN (?, ?) AND NOT {_NOISE} AND coalesce({column}, '') <> ''
            GROUP BY 1 ORDER BY 2 DESC, 3 DESC, 1""",
                           [month, previous or "", *period.params, month, previous or ""]).fetchall()

    def places(found: list[tuple]) -> list[dict]:
        return [{"name": n, "now": now, "before": before if previous else None} for n, now, before in found[:PLACES]]

    return {"locations": places(rows("prisma_access_location", _LET_THROUGH)),
            "countries": places([r for r in rows("source_location", "inbound") if _is_country(r[0]) and (r[1] or r[2])])}
