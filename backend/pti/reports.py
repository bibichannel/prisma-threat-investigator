"""Monthly customer report: a draft per month, and the content its Word (report_word.py) and Excel (report_excel.py)
files show.

The report is written per finding (findings.py), not per case: Word is a two-page overview with the actions the
customer has to take, Excel holds every case, indicator and log behind it. All report text is English. A draft keeps
only what the analyst changed, so it follows new imports and verdicts until the files are exported.
"""
from __future__ import annotations

import calendar
import json
import re
from datetime import date

from . import findings, gaps, insights, stats
from .cases import GROUPED_LOGS, SEV_WEIGHT
from .period import Period

FIELDS = ("title", "narrative", "gap_ids", "edits")


class InvalidReport(ValueError):
    pass


def month_range(month: str) -> tuple[str, str]:
    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", month or ""):
        raise InvalidReport("month must look like 2026-11")
    y, m = map(int, month.split("-"))
    return f"{month}-01", f"{month}-{calendar.monthrange(y, m)[1]:02d}"


def month_name(date_from: str) -> str:
    d = date.fromisoformat(date_from)
    return f"{calendar.month_name[d.month]} {d.year}"


# ---- drafts ----------------------------------------------------------------------------------

def create(con, tenant: str, month: str, location: str | None = None) -> dict:
    """A draft for one month, optionally limited to one Prisma Access location (a site report)."""
    date_from, date_to = month_range(month)
    location = (location or "").strip() or None
    found = gaps.detect(con, tenant, date_from, date_to, location, reduction=False)
    where = f"{tenant}, {location}" if location else tenant
    rid = con.execute("""INSERT INTO reports (tenant, date_from, date_to, location, title, narrative, gap_ids, edits)
                         VALUES (?, ?, ?, ?, ?, '', ?, '{}') RETURNING id""",
                      [tenant, date_from, date_to, location, f"Monthly threat report: {where}, {month_name(date_from)}",
                       json.dumps([g["id"] for g in found])]).fetchone()[0]
    return get(con, rid)


def get(con, rid: int) -> dict | None:
    row = con.execute(f"""SELECT id, tenant, date_from, date_to, location, created_at, updated_at, {', '.join(FIELDS)}
                          FROM reports WHERE id = ?""", [rid]).fetchone()
    if not row:
        return None
    rid, tenant, dfrom, dto, location, created, updated, title, narrative, gap_ids, edits = row
    return {"id": rid, "tenant": tenant, "date_from": dfrom.isoformat(), "date_to": dto.isoformat(),
            "location": location,
            "created_at": created.isoformat(), "updated_at": updated.isoformat(), "title": title,
            "narrative": narrative or "", "gap_ids": json.loads(gap_ids), "edits": json.loads(edits or "{}")}


def update(con, rid: int, changes: dict) -> dict | None:
    if not get(con, rid):
        return None
    if changes.get("edits") is not None:
        try:
            findings.check_edits(changes["edits"])
        except findings.InvalidEdits as e:
            raise InvalidReport(str(e)) from e
    for field, value in changes.items():
        if field not in FIELDS or value is None:
            continue
        stored = value if field in ("title", "narrative") else json.dumps(value)
        con.execute(f"UPDATE reports SET {field} = ?, updated_at = current_timestamp WHERE id = ?", [stored, rid])
    return get(con, rid)


def list_reports(con, tenant: str | None = None) -> list[dict]:
    sql, params = "SELECT id FROM reports", []
    if tenant:
        sql += " WHERE tenant = ?"; params.append(tenant)
    return [get(con, r) for r, in con.execute(sql + " ORDER BY id DESC", params).fetchall()]


# ---- content shared by Word and Excel -----------------------------------------------------------

SCANNING = "Scanning and exploit attempts"
# The same signatures on traffic that a user started: usually the content of a page or file, not an attack on the network
OUTBOUND = "Flagged outbound connections"

# Threat categories as a reader thinks of them; anything else is "Other"
KINDS = [
    ("Low-value DNS (parked, new, ads)", {"dns-parked", "dns-new-domain", "dns-benign", "dns-adtracking"}),
    ("Malware and C2 domains", {"dns-malware", "dns-c2"}),
    ("Phishing domains", {"dns-phishing"}),
    ("Proxy / VPN", {"dns-proxy"}),
    (SCANNING, {"info-leak", "code-execution", "inline-cloud-exploit", "overflow",
                                              "sql-injection", "brute-force"}),
    ("Protocol anomalies", {"protocol-anomaly"}),
    ("Grayware, miners and botnets", {"dns-grayware", "grayware", "cryptominer", "botnet", "hacktool"}),
]

# Requests from the untrust zone to the explicit proxy with a missing, wrong or mismatched host name. The firewall files
# them under a DNS category (dns-benign, often High), but nobody looked up a domain: a DNS category on inbound traffic
# is this.
INVALID_PROXY = "Invalid requests to the proxy"


def _kind(category: str | None, inbound: bool) -> str:
    if inbound and (category or "").startswith("dns"):
        return INVALID_PROXY
    kind = next((name for name, members in KINDS if category in members), "Other")
    return OUTBOUND if kind == SCANNING and not inbound else kind


def kinds(categories: list[dict]) -> list[dict]:
    """Events per kind, stopped and let through, biggest first with "Other" last."""
    out: dict[str, list[int]] = {}
    for c in categories:
        inbound, inbound_allowed = c["inbound"], c["inbound_allowed"]
        for kind, logs, allowed in ((_kind(c["category"], True), inbound, inbound_allowed),
                                    (_kind(c["category"], False), c["logs"] - inbound, c["allowed"] - inbound_allowed)):
            row = out.setdefault(kind, [0, 0])
            row[0] += logs - allowed
            row[1] += allowed
    rows = [{"kind": k, "stopped": s, "allowed": a} for k, (s, a) in out.items() if s + a]
    return sorted(rows, key=lambda r: (r["kind"] == "Other", -(r["stopped"] + r["allowed"])))


def severities(con, period: Period) -> list[dict]:
    """Per severity, worst first: events, events let through, the main kind of event, and the cases whose most
    severe event of the period it is. An event without a known severity counts as Informational, as in cases.py."""
    names = sorted(SEV_WEIGHT, key=SEV_WEIGHT.get, reverse=True)
    listed = ", ".join(f"'{n}'" for n in names)
    rank = f"coalesce(list_position([{listed}], g.severity), {len(names)})"
    out = [{"severity": n, "logs": 0, "allowed": 0, "cases": 0, "review": 0, "kinds": {}} for n in names]
    allowed = ", ".join(f"'{a}'" for a in stats.ALLOWED)
    worst: dict[str, tuple[int, str]] = {}
    for sev, category, inbound, case, tier, logs, let_through in con.execute(f"""
            WITH g AS ({GROUPED_LOGS} {period.where})
            SELECT {rank}, g.category, g.inbound, c.id, c.tier, count(*), count(*) FILTER (WHERE g.action IN ({allowed}))
            FROM g JOIN cases c ON c.tenant = g.tenant AND c.entity = g.entity AND c.category = g.category
                               AND c.threat = g.threat
            GROUP BY ALL""", period.params).fetchall():
        row, kind = out[sev - 1], _kind(category, inbound)
        row["logs"] += logs
        row["allowed"] += let_through
        row["kinds"][kind] = row["kinds"].get(kind, 0) + logs
        worst[case] = min(worst.get(case, (sev, tier)), (sev, tier))
    for sev, tier in worst.values():
        out[sev - 1]["cases"] += 1
        out[sev - 1]["review"] += tier != "P3"
    for row in out:
        found = row.pop("kinds")
        row["main"] = max(found.items(), key=lambda kv: (kv[1], kv[0])) if found else None
    return out


# What a spreadsheet or Word file cannot hold: control characters, seen in logged URLs and file names
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")


def clean(value):
    return _CONTROL.sub("", value) if isinstance(value, str) else value


QUIET_DAYS = 2  # days without a log at the end of a month that do not make it a partial one


def period_label(c: dict) -> str:
    """The days the logs really cover, which is not the whole month when the export was made before its end."""
    first, last = c["days"]
    if not first:
        return "no logs"
    missing = (date.fromisoformat(c["report"]["date_to"]) - date.fromisoformat(last)).days
    return f"logs of {first} to {last}" + (" (partial month)" if missing > QUIET_DAYS else "")


def review(con, report: dict) -> dict:
    """The findings of a draft for the review screen."""
    found = gaps.detect(con, report["tenant"], report["date_from"], report["date_to"], report.get("location"),
                        reduction=False)
    return findings.summary(findings.build(con, report, found))


def content(con, report: dict, logs: bool = False) -> dict:
    """Everything the Word and Excel files show; `logs` adds the evidence logs (Excel only)."""
    tenant, dfrom, dto, loc = report["tenant"], report["date_from"], report["date_to"], report.get("location")
    period = Period(tenant, dfrom, dto, loc)
    found = gaps.detect(con, tenant, dfrom, dto, loc)
    selected = [g for g in found if g["id"] in report["gap_ids"]]
    result = findings.build(con, report, found)
    st = stats.period_stats(con, tenant, dfrom, dto, loc)
    first, last = con.execute(f"SELECT min(ts), max(ts) FROM logs {period.where}", period.params).fetchone()
    trend = [m for m in insights.trend(con, tenant, loc) if m["month"] <= dfrom[:7]]
    out = {"report": report, "month": month_name(dfrom), **result,
           "gaps": selected, "all_gaps": found, "previous_gaps": _previous_gaps(con, tenant, dfrom, loc),
           "reduction": gaps.total_reduction(con, tenant, dfrom, dto, loc, [g["id"] for g in selected]),
           "stats": st, "kinds": kinds(st["categories"]),
           "severities": severities(con, period), "trend": trend, "before": _month_before(trend, dfrom[:7]),
           "days": [d and d.date().isoformat() for d in (first, last)],
           "locations": [s for s in insights.locations(con, tenant, dfrom, dto) if not loc or s["location"] == loc],
           "rising": insights.rising(con, tenant, dfrom[:7], loc), "geo": insights.geo(con, tenant, dfrom, dto, loc)}
    if logs:
        out["logs"] = _evidence(con, period, result)
    return out


LOGS_PER_CASE = 2000    # newest logs of one case in the workbook
LOGS_IN_FILE = 100_000  # and of all cases together, so the file still opens
LOG_COLUMNS = {"ts": "Time (UTC)", "severity": "Severity", "action": "Action", "threat_name_firewall": "Threat",
               "source_user": "Source user", "source_address": "Source IP", "destination_address": "Destination IP",
               "destination_port": "Port", "application": "Application", "target": "URL / domain", "rule": "Rule",
               "prisma_access_location": "Location", "session_id": "Session ID"}


def _evidence(con, period: Period, result: dict) -> list[dict]:
    """The logs behind each case, in the order of the findings: the newest LOGS_PER_CASE of a case, and of every
    case fewer when the file would pass LOGS_IN_FILE, so no case is left without evidence."""
    ids = [i for f in result["findings"] for i in f["case_ids"]]
    if not ids:
        return []
    per_case = LOGS_PER_CASE
    while per_case > 1 and sum(min(result["cases"][i]["logs"], per_case) for i in ids) > LOGS_IN_FILE:
        per_case //= 2
    cols = [c for c in LOG_COLUMNS if c != "target"]
    rows = con.execute(f"""
        WITH g AS ({GROUPED_LOGS} {period.where})
        SELECT c.id, {", ".join("g." + c for c in cols)},
               coalesce(nullif(g.url_domain, ''), CASE WHEN g.category LIKE 'dns%' THEN g.file_name END)
        FROM g JOIN cases c
          ON c.tenant = g.tenant AND c.entity = g.entity AND c.category = g.category AND c.threat = g.threat
        WHERE c.id IN (SELECT unnest(?))
        QUALIFY row_number() OVER (PARTITION BY c.id ORDER BY g.ts DESC) <= {per_case}
        ORDER BY list_position(?, c.id), g.ts DESC""", [*period.params, ids, ids]).fetchall()
    return [dict(zip(["case", *cols, "target"], r)) for r in rows]


def _previous_gaps(con, tenant: str, date_from: str, location: str | None) -> list[dict] | None:
    """Gaps of the month before the report month, or None when that month has no logs."""
    d = date.fromisoformat(date_from)
    prev = f"{d.year - (d.month == 1)}-{(d.month - 2) % 12 + 1:02d}"
    pfrom, pto = month_range(prev)
    p = Period(tenant, pfrom, pto, location)
    has_logs = con.execute(f"SELECT count(*) FROM logs {p.where}", p.params).fetchone()[0]
    return gaps.detect(con, tenant, pfrom, pto, location, reduction=False) if has_logs else None



REDUCTION_KEYS = ("events", "allowed", "high_allowed", "cases")
REDUCTION_COLUMNS = ["Fewer threat events", "Fewer allowed events", "Fewer High/Critical allowed",
                     "Cases fully covered"]


def reduction_text(r: dict) -> str:
    """One line for an expected reduction (see gaps.KIND)."""
    parts = []
    if r["events"]:
        parts.append(f"{r['events']:,} fewer threat events")
    if r["allowed"]:
        parts.append(f"{r['allowed']:,} fewer allowed events ({r['high_allowed']:,} High/Critical)")
    if r["cases"]:
        parts.append(f"{r['cases']:,} case{'s' if r['cases'] != 1 else ''} fully covered")
    return ", ".join(parts) or "No fewer events: the change adds inspection rather than removing events"



def _month_before(trend: list[dict], month: str) -> dict | None:
    """The trend row of the calendar month before `month` ("2026-11"), if it has logs."""
    y, m = map(int, month.split("-"))
    prev = f"{y - (m == 1)}-{(m - 2) % 12 + 1:02d}"
    return next((t for t in trend if t["month"] == prev), None)


def filename(report: dict, ext: str, anonymised: bool = False) -> str:
    who = "customer" if anonymised else report["tenant"]
    site = f"-{report['location']}" if report.get("location") and not anonymised else ""
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", f"threat-report-{who}{site}-{report['date_from'][:7]}")
    return f"{safe}{'-anonymised' if anonymised else ''}.{ext}"
