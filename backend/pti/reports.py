"""Monthly customer report: an editable draft, rendered as a Word document (with charts) and Excel.

All report text is English. The draft keeps the analyst's choices (which cases and gaps go in, key findings,
narrative) so a report can be reworked and exported again.
"""
from __future__ import annotations

import calendar
import io
import json
import re
from datetime import date

from . import cases, countries, enrich, followup, gaps, insights, stats, verdicts
from .period import Period

PRESELECT_TIERS = ("P1", "P2")
PRESELECT_LIMIT = 25
EXCLUDED_STATUSES = ("false_positive", "benign", "risk_accepted")
FIELDS = ("title", "key_points", "narrative", "case_ids", "gap_ids")


class InvalidReport(ValueError):
    pass


def month_range(month: str) -> tuple[str, str]:
    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", month or ""):
        raise InvalidReport("month must look like 2026-11")
    y, m = map(int, month.split("-"))
    return f"{month}-01", f"{month}-{calendar.monthrange(y, m)[1]:02d}"


def _month_name(date_from: str) -> str:
    d = date.fromisoformat(date_from)
    return f"{calendar.month_name[d.month]} {d.year}"


# ---- drafts ----------------------------------------------------------------------------------

def create(con, tenant: str, month: str, location: str | None = None) -> dict:
    """A draft for one month, optionally limited to one Prisma Access location (a site report)."""
    date_from, date_to = month_range(month)
    location = (location or "").strip() or None
    candidates = [c for c in cases.list_cases(con, tenant=tenant, date_from=date_from, date_to=date_to, limit=100000)
                  if c["tier"] in PRESELECT_TIERS and c["status"] not in EXCLUDED_STATUSES]
    if location:
        here = cases.case_ids_in(con, Period(tenant, date_from, date_to, location))
        candidates = [c for c in candidates if c["id"] in here]
    candidates.sort(key=lambda c: (PRESELECT_TIERS.index(c["tier"]), -c["score"]))
    picked = [c["id"] for c in candidates[:PRESELECT_LIMIT]]
    found = gaps.detect(con, tenant, date_from, date_to, location, reduction=False)
    st = stats.period_stats(con, tenant, date_from, date_to, location)
    where = f"{tenant}, {location}" if location else tenant
    rid = con.execute("""INSERT INTO reports (tenant, date_from, date_to, location, title, key_points, narrative,
                                              case_ids, gap_ids)
                         VALUES (?, ?, ?, ?, ?, ?, '', ?, ?) RETURNING id""",
                      [tenant, date_from, date_to, location,
                       f"Threat investigation report: {where}, {_month_name(date_from)}",
                       json.dumps(_key_points(st, found, len(picked))), json.dumps(picked),
                       json.dumps([g["id"] for g in found])]).fetchone()[0]
    return get(con, rid)


def _key_points(st: dict, found: list[dict], picked: int) -> list[str]:
    k = st["kpis"]
    total = sum(k["cases"].values())
    points = [f"{k['logs']:,} threat logs were grouped into {total:,} cases; {k['cases']['P1']} need action (P1) "
              f"and {k['cases']['P2']} need review (P2)."]
    if k["high_allowed"]:
        points.append(f"{k['high_allowed']:,} High/Critical threat events were allowed through instead of blocked.")
    if picked:
        points.append(f"{picked} cases are described in this report with their indicators and recommended actions.")
    if found:
        top = found[0]
        points.append(f"{len(found)} policy gaps were found; the most important is \"{top['title']}\".")
    if st["top_users"] and k["logs"]:
        u = st["top_users"][0]
        share = 100 * u["logs"] / k["logs"]
        if share >= 20:
            points.append(f"One source ({u['entity']}) produced {share:.0f}% of all threat logs.")
    return points[:5]


def get(con, rid: int) -> dict | None:
    row = con.execute(f"""SELECT id, tenant, date_from, date_to, location, created_at, updated_at, {', '.join(FIELDS)}
                          FROM reports WHERE id = ?""", [rid]).fetchone()
    if not row:
        return None
    rid, tenant, dfrom, dto, location, created, updated, title, points, narrative, case_ids, gap_ids = row
    return {"id": rid, "tenant": tenant, "date_from": dfrom.isoformat(), "date_to": dto.isoformat(),
            "location": location,
            "created_at": created.isoformat(), "updated_at": updated.isoformat(), "title": title,
            "key_points": json.loads(points), "narrative": narrative or "", "case_ids": json.loads(case_ids),
            "gap_ids": json.loads(gap_ids)}


def update(con, rid: int, changes: dict) -> dict | None:
    if not get(con, rid):
        return None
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

def _in_period(con, case: dict, period: Period) -> dict | None:
    """Log count, days, first/last time, actions and top severity of a case inside the report period."""
    row = con.execute(f"""
        WITH g AS ({cases.GROUPED_LOGS} {period.where})
        SELECT count(*), count(DISTINCT CAST(ts AS DATE)), min(ts), max(ts),
               list(DISTINCT action ORDER BY action) FILTER (WHERE coalesce(action, '') <> ''),
               list(DISTINCT severity) FILTER (WHERE severity IS NOT NULL)
        FROM g WHERE entity = ? AND category = ? AND threat = ?
    """, [*period.params, case["entity"], case["category"], case["threat"]]).fetchone()
    count, days, first, last, actions, sevs = row
    if not count:
        return None
    top = max(sevs or [None], key=lambda s: cases.SEV_WEIGHT.get(s, 0))
    return {"log_count": count, "days": days, "first_ts": first.isoformat(), "last_ts": last.isoformat(),
            "actions": actions or [], "top_severity": top or case["top_severity"]}


def content(con, report: dict) -> dict:
    """Everything the Word and Excel exports show. A case spans every month it was seen, so its figures (logs, days,
    dates, actions, severity) are replaced by those of the report period; the whole history stays under "ever"."""
    tenant, dfrom, dto, loc = report["tenant"], report["date_from"], report["date_to"], report.get("location")
    period = Period(tenant, dfrom, dto, loc)
    detail = []
    for cid in report["case_ids"]:
        c = cases.get_case(con, cid)
        if not c:
            continue
        c["ever"] = {"log_count": c["log_count"], "first_ts": c["first_ts"], "last_ts": c["last_ts"]}
        c.update(_in_period(con, c, period) or {"log_count": 0, "days": 0, "actions": []})
        enrich.attach(con, c["iocs"])
        flagged = [i for i in c["iocs"] if (i.get("enrichment") or {}).get("verdict") in ("malicious", "suspicious")]
        c["iocs"] = flagged + [i for i in c["iocs"][:cases.ENRICH_LIMIT] if i not in flagged]
        notes = [e["note"] for e in verdicts.events(con, cid) if e.get("note")]
        c["last_note"] = notes[-1] if notes else ""
        detail.append(c)
    order = {"P1": 0, "P2": 1, "P3": 2}
    detail.sort(key=lambda c: (order.get(c["tier"], 3), -c["score"]))
    found = gaps.detect(con, tenant, dfrom, dto, loc)
    selected_gaps = [g for g in found if g["id"] in report["gap_ids"]]
    reduction = gaps.total_reduction(con, tenant, dfrom, dto, loc, [g["id"] for g in selected_gaps])
    sites = insights.locations(con, tenant, dfrom, dto)
    return {"report": report, "cases": detail, "gaps": selected_gaps, "all_gaps": found, "reduction": reduction,
            "previous_gaps": _previous_gaps(con, tenant, dfrom, loc),
            "stats": stats.period_stats(con, tenant, dfrom, dto, loc), "month": _month_name(dfrom),
            "trend": [m for m in insights.trend(con, tenant, loc) if m["month"] <= dfrom[:7]],
            "locations": [s for s in sites if not loc or s["location"] == loc],
            "rising": insights.rising(con, tenant, dfrom[:7], loc),
            "geo": insights.geo(con, tenant, dfrom, dto, loc)}


def _previous_gaps(con, tenant: str, date_from: str, location: str | None) -> list[dict] | None:
    """Gaps of the month before the report month, or None when that month has no logs."""
    d = date.fromisoformat(date_from)
    prev = f"{d.year - (d.month == 1)}-{(d.month - 2) % 12 + 1:02d}"
    pfrom, pto = month_range(prev)
    p = Period(tenant, pfrom, pto, location)
    has_logs = con.execute(f"SELECT count(*) FROM logs {p.where}", p.params).fetchone()[0]
    return gaps.detect(con, tenant, pfrom, pto, location, reduction=False) if has_logs else None


STATUS_LABEL = {"new": "Open", "investigating": "Investigating", "tp_resolved": "Resolved (true positive)",
                "benign": "Benign (expected activity)",
                "false_positive": "False positive", "risk_accepted": "Risk accepted"}

METHODOLOGY = [
    "Threat logs exported from Strata Logging Service are grouped into cases by user or host, threat category and "
    "threat. Traffic from the internet is grouped by the internal target.",
    "P1 (act now): command-and-control, malware, phishing, crypto-mining and hacking-tool categories, WildFire "
    "malware, or High/Critical threats that were allowed. Blocked inbound attacks are not P1.",
    "P2 (review): proxy/VPN avoidance, grayware, dynamic DNS, brute force, exploit attempts; blocked inbound "
    "High/Critical attacks seen at least 3 times; or anything repeated 50 times or more.",
    "P3: everything else, reported as statistics only. A case whose indicator was blocked in one place but allowed "
    "in another is raised to P1 (allowed side) or P2 (blocked side).",
    "Indicators (public IPs, external domains, URLs, file hashes) are checked against VirusTotal, AbuseIPDB, "
    "AlienVault OTX, abuse.ch, GreyNoise, Shodan InternetDB, RDAP and IPinfo. User names and internal addresses "
    "are never sent to these services.",
]


# ---- Excel -----------------------------------------------------------------------------------------

def to_xlsx(c: dict) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill

    wb = Workbook()
    head = Font(bold=True, color="FFFFFF")
    fill = PatternFill("solid", fgColor="1F3A5F")

    def sheet(ws, header, rows, widths):
        ws.append(header)
        for cell in ws[1]:
            cell.font, cell.fill = head, fill
        for r in rows:
            ws.append(r)
        for i, w in enumerate(widths):
            ws.column_dimensions[chr(65 + i)].width = w
        for row in ws.iter_rows(min_row=2):
            for cell in row:
                cell.alignment = Alignment(wrap_text=True, vertical="top")
        ws.freeze_panes = "A2"

    ws = wb.active
    ws.title = "Cases"
    # Logs to Last seen: the report month; the "(ever)" columns: the whole history of the case
    sheet(ws, ["Case", "Priority", "User / host", "Threat", "Category", "Severity", "Action", "Logs", "First seen",
               "Last seen", "First seen (ever)", "Logs (ever)", "MITRE ATT&CK", "Status", "Analyst note",
               "Why this priority", "Recommended actions"],
          [[k["id"], k["tier"], k["entity"], k["threat"], k["category"], k["top_severity"], ", ".join(k["actions"]),
            k["log_count"], _day(k["first_ts"]), _day(k["last_ts"]), _day(k["ever"]["first_ts"]),
            k["ever"]["log_count"], f"{k['mitre']} {k['mitre_name']}".strip(),
            STATUS_LABEL.get(k["status"], k["status"]), k["last_note"], k["reason"], "\n".join(k["playbook"])]
           for k in c["cases"]],
          [13, 9, 26, 34, 18, 10, 14, 8, 17, 17, 17, 10, 30, 18, 30, 40, 60])
    acts = wb.create_sheet("Actions", 0)  # first: the sheet the customer's operations team works from
    sheet(acts, ACTION_COLUMNS,
          [[a["action"], a["type"], a["target"], a["case"], "Yes" if a["already_blocked"] else "No", a["reason"],
            a["follow_up"], a["tier"], a["entity"], a["threat"]] for a in action_rows(c)],
          [14, 11, 40, 13, 14, 60, 40, 9, 26, 34])
    acts.auto_filter.ref = acts.dimensions  # filter by action, the point of the sheet
    sheet(wb.create_sheet("IOCs"), ["Case", "Type", "Indicator", "Verdict", "Flagged by", "Details"],
          [[k["id"], i["type"], i["value"], _verdict(i), ", ".join((i.get("enrichment") or {}).get("flagged_by", [])),
            _sources_text(i)] for k in c["cases"] for i in k["iocs"]],
          [13, 9, 46, 13, 30, 80])
    sheet(wb.create_sheet("Policy changes"), ["Gap", "Severity", "Finding", "Evidence", "Recommendation", "Effort",
                                              "Expected effect", "Rules involved", "Logs", "Users / hosts",
                                              "Example cases", *REDUCTION_COLUMNS],
          [[g["id"], g["severity"], g["title"], g["evidence"], g["recommendation"], g["effort"], g["effect"],
            ", ".join(g["rules"]), g["logs"], g["users"], ", ".join(g["case_ids"]),
            *(g["reduction"][k] for k in REDUCTION_KEYS)] for g in c["gaps"]]
          + ([["All selected (each log once)", *[None] * 10, *(c["reduction"][k] for k in REDUCTION_KEYS)]]
             if c["gaps"] else []),
          [7, 10, 40, 50, 70, 10, 45, 30, 10, 12, 30, 14, 14, 16, 14])
    st = c["stats"]
    ws = wb.create_sheet("Statistics")
    k = st["kpis"]
    rows = [["Threat logs", k["logs"]], ["P1 cases", k["cases"]["P1"]], ["P2 cases", k["cases"]["P2"]],
            ["P3 cases", k["cases"]["P3"]], ["High/Critical allowed", k["high_allowed"]],
            ["High/Critical blocked", k["high_blocked"]], [], ["Category", "Logs", "Cases", "Allowed logs"]]
    rows += [[x["category"], x["logs"], x["cases"], x["allowed"]] for x in st["categories"]]
    rows += [[], ["MITRE technique", "Name", "Cases", "Logs"]]
    rows += [[m["technique"], m["name"], m["cases"], m["logs"]] for m in st["mitre"]]
    rows += [[], ["Top user / host", "Logs", "", ""]]
    rows += [[u["entity"], u["logs"]] for u in st["top_users"]]
    rows += [[], ["Weekday (UTC hours 0-23 →)", *range(24)]]
    rows += [[DAYS[d], *row] for d, row in enumerate(st["hour_of_week"])]
    rows += [[], ["Severity", "Action", "Logs"]]
    rows += [[x["severity"], x["action"], x["logs"]] for x in st["severity_action"]]
    sheet(ws, ["Measure", "Value", "", ""], rows, [32, 30, 10, 14])
    sheet(wb.create_sheet("Trend"), ["Month", "Threat logs", "High/Critical allowed", "P1 cases", "P2 cases",
                                     "Cases decided", "False positive %", "Median hours to verdict", "Policy gaps"],
          [[m["month"], m["logs"], m["high_allowed"], m["cases"]["P1"], m["cases"]["P2"], m["decided"],
            m["false_positive_rate"], m["mttr_hours"], ", ".join(m["gaps"])] for m in c["trend"]],
          [10, 12, 14, 10, 10, 12, 14, 16, 24])
    sheet(wb.create_sheet("Locations"), ["Prisma Access location", "Threat logs", "Users / hosts",
                                         "High/Critical allowed", "High/Critical blocked", "Allowed %", "P1 cases",
                                         "P2 cases"],
          [[s["location"], s["logs"], s["users"], s["high_allowed"], s["high_blocked"], s["allowed_pct"],
            s["cases"]["P1"], s["cases"]["P2"]] for s in c["locations"]],
          [30, 12, 12, 14, 14, 10, 10, 10])
    geo = c["geo"]
    sheet(wb.create_sheet("Countries"), ["Direction", "Country", "Code", "Logs", "Sources / users",
                                         "Allowed (inbound) / High (outbound)"],
          [["Inbound attacks", countries.name(g["country"]), g["country"], g["logs"], g["sources"], g["allowed"]]
           for g in geo["inbound"]] +
          [["Outbound allowed", countries.name(g["country"]), g["country"], g["logs"], g["users"], g["high"]]
           for g in geo["outbound_allowed"]] +
          [["Other", o["label"], o["code"], o["logs"], "", ""] for o in geo["other"]],
          [18, 26, 8, 10, 16, 22])
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]


def _busiest_hours(week: list[list[int]], top: int = 10) -> list[tuple[str, int, int]]:
    cells = sorted(((n, d, h) for d, row in enumerate(week) for h, n in enumerate(row) if n), reverse=True)[:top]
    return [(DAYS[d], h, n) for n, d, h in cells]


def _day(value) -> str:
    return value[:16].replace("T", " ") if isinstance(value, str) else (value.strftime("%Y-%m-%d %H:%M") if value else "")


ACTION_COLUMNS = ["Action", "Target type", "Target", "Case", "Already blocked", "Reason", "Follow-up", "Priority",
                  "User / host", "Threat"]


def _still_allowed(r: dict) -> str:
    s = r.get("still_allowed")
    return f"Block recommended {s['since']}, still allowed ({s['logs']:,} logs since)" if s else ""


def action_rows(c: dict) -> list[dict]:
    """Follow-up action of every indicator of the report's cases, strongest action first, then by priority."""
    out = [{**r, "case": x["id"], "tier": x["tier"], "entity": x["entity"], "threat": x["threat"],
            "follow_up": _still_allowed(r)} for x in c["cases"] for r in x["followup"]["rows"]]
    tiers = {"P1": 0, "P2": 1, "P3": 2}
    return sorted(out, key=lambda a: (followup.ACTIONS.index(a["action"]), tiers.get(a["tier"], 3), a["case"]))


def _verdict(ioc: dict) -> str:
    if ioc.get("shareable") is False:
        return "internal"
    e = ioc.get("enrichment")
    return e["verdict"] if e else "not checked"


def _sources_text(ioc: dict) -> str:
    e = ioc.get("enrichment") or {}
    return "\n".join(f"{s['label']}: {s['error'] or s['summary'] or ''}" for s in e.get("sources", []))


# ---- Word ---------------------------------------------------------------------------------------------

GLOSSARY = [
    ("P1 / P2 / P3", "Priority of a case: act now / review / statistics only. See Appendix B."),
    ("Case", "Threat logs of one user or host for the same threat, grouped so each is handled once."),
    ("Allowed (alert)", "The firewall logged the threat but let the traffic through."),
    ("Sinkhole", "A DNS query for a malicious domain was answered with a harmless address, so the connection failed."),
    ("Prisma Access location", "Where the traffic entered Prisma Access: a mobile-user region, a remote network "
                               "(branch) or a service connection (data centre)."),
    ("IOC", "Indicator of compromise: an IP address, domain, URL or file hash tied to a threat."),
    ("MITRE ATT&CK", "A public catalogue of attacker techniques, used to describe what a threat tries to do."),
    ("Time to verdict", "Hours from the import that first showed a case to the analyst's decision."),
]
ASSESSMENT = {
    "High": "Threats with High or Critical severity reached their target this month.",
    "Elevated": "Malicious activity was seen on user devices (P1 cases), but High/Critical threats were blocked.",
    "Moderate": "Only lower-risk activity needed review; nothing critical got through.",
    "Low": "No case needed action this month.",
}


def assessment(st: dict, gaps_found: list[dict]) -> tuple[str, str]:
    """Overall rating for the executive summary, with the reason."""
    k = st["kpis"]
    if k["high_allowed"]:
        level = "High"
    elif k["cases"]["P1"]:
        level = "Elevated"
    elif k["cases"]["P2"] or gaps_found:
        level = "Moderate"
    else:
        level = "Low"
    return level, ASSESSMENT[level]


def _seen_before(x: dict) -> bool:
    """Whether a reported case was first seen before the report month."""
    return "ever" in x and _day(x["ever"]["first_ts"]) < _day(x["first_ts"])[:8] + "01"


def _why(x: dict) -> str:
    """The priority is set over the whole case, so say so when the case started before the report month."""
    if not _seen_before(x):
        return x["reason"]
    return f"{x['reason']} (priority set over the whole case since {_day(x['ever']['first_ts'])[:10]})"


def _what_happened(x: dict, month: str) -> str:
    """Figures of the report month; a case first seen earlier says so, with its whole count."""
    acts = ", ".join(x["actions"]) or "no action recorded"
    when = f"in {month} ({_day(x['first_ts'])} to {_day(x['last_ts'])})"
    if x["inbound"]:
        who = x["entity"].replace("Internet → ", "")
        text = (f"{x['log_count']:,} {x['category']} events from the internet targeted {who} {when}. "
                f"Threat: {x['threat']}. Firewall action: {acts}.")
    else:
        text = (f"{x['entity']} produced {x['log_count']:,} {x['category']} events on {x['days']} day(s) {when}. "
                f"Threat: {x['threat']}. Firewall action: {acts}.")
    if _seen_before(x):
        ever = x["ever"]
        text += f" First seen {_day(ever['first_ts'])[:10]}; {ever['log_count']:,} events since then."
        if x.get("recurring"):
            text += " It came back after being resolved as a true positive."
    return text


def _impact(x: dict) -> str:
    acts = set(x["actions"])
    if acts & {"alert", "allow"}:
        text = ("The traffic was let through, so the threat may have reached its target. "
                "Treat the host as possibly compromised until it has been checked.")
    elif x["category"] == "dns-proxy":
        text = ("The firewall sinkholed the DNS queries, so the proxy/VPN could not connect. The queries show a "
                "proxy, VPN or unblocker client on the host that tries to get around the security policy.")
    elif acts & {"sinkhole"}:
        text = ("The firewall sinkholed the DNS queries, so no connection was made. The queries themselves show "
                "software on the host trying to reach a malicious domain (malware, adware or a browser extension).")
    else:
        text = "The firewall blocked the traffic; there is no sign that the threat succeeded."
    flagged = [i for i in x["iocs"] if (i.get("enrichment") or {}).get("verdict") in ("malicious", "suspicious")]
    if flagged:
        names = ", ".join(i["value"] for i in flagged[:3])
        text += f" {len(flagged)} of {len(x['iocs'])} indicators are flagged by threat intelligence ({names})."
    return text


def to_docx(c: dict) -> bytes:
    from docx import Document
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt, RGBColor

    from . import charts

    r, st, k = c["report"], c["stats"], c["stats"]["kpis"]
    navy = RGBColor(0x1F, 0x3A, 0x5F)
    doc = Document()
    sec = doc.sections[0]
    sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)
    sec.left_margin = sec.right_margin = Cm(2.0)
    sec.top_margin, sec.bottom_margin = Cm(2.0), Cm(2.0)
    normal = doc.styles["Normal"]
    normal.font.name, normal.font.size = "Calibri", Pt(10.5)
    for name, size in (("Heading 1", 15), ("Heading 2", 12), ("Heading 3", 11)):
        doc.styles[name].font.color.rgb, doc.styles[name].font.size = navy, Pt(size)
        doc.styles[name].font.name = "Calibri"

    def para(text="", bold_lead=None, style=None, size=None, italic=False):
        p = doc.add_paragraph(style=style)
        if bold_lead:
            p.add_run(bold_lead).bold = True
        run = p.add_run(str(text))
        run.italic = italic
        if size:
            run.font.size = Pt(size)
        return p

    def bullets(items):
        for item in items:
            doc.add_paragraph(str(item), style="List Bullet")

    def table(header, rows, widths=None):
        """A table; header=None for a two-column fact sheet without a header row."""
        cols = len(header) if header else len(rows[0])
        t = doc.add_table(rows=1 if header else 0, cols=cols)
        t.style = "Light Grid Accent 1"
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        if widths:
            t.autofit = False
            layout = OxmlElement("w:tblLayout"); layout.set(qn("w:type"), "fixed")
            t._tbl.tblPr.append(layout)
            for col, w in zip(t.columns, widths):
                col.width = Cm(w)
        for cell, h in zip(t.rows[0].cells if header else [], header or []):
            cell.text = ""
            cell.paragraphs[0].add_run(str(h)).bold = True
        for row in rows:
            cells = t.add_row().cells
            for cell, v in zip(cells, row):
                cell.text = "" if v is None else str(v)
        for row in t.rows:
            for i, cell in enumerate(row.cells):
                for p in cell.paragraphs:
                    for run in p.runs:
                        run.font.size = Pt(9)
                if widths:
                    cell.width = Cm(widths[i])
        doc.add_paragraph()
        return t

    def chart(png, caption):
        if not png:
            return
        doc.add_picture(io.BytesIO(png), width=Cm(16.5))
        doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
        para(caption, size=8.5, italic=True).alignment = WD_ALIGN_PARAGRAPH.CENTER

    def page_field(paragraph):
        run = paragraph.add_run()
        for tag, text in (("begin", None), (None, "PAGE"), ("end", None)):
            if tag:
                el = OxmlElement("w:fldChar"); el.set(qn("w:fldCharType"), tag)
            else:
                el = OxmlElement("w:instrText"); el.set(qn("xml:space"), "preserve"); el.text = text
            run._r.append(el)

    # -- cover ----------------------------------------------------------------------------------
    for _ in range(6):
        doc.add_paragraph()
    title = doc.add_paragraph()
    tr = title.add_run(r["title"])
    tr.bold, tr.font.size, tr.font.color.rgb = True, Pt(24), navy
    para("Monthly threat investigation report · Prisma Access", size=13)
    doc.add_paragraph()
    level, why = assessment(st, c["gaps"])
    table(None, [["Reporting period", f"{r['date_from']} to {r['date_to']}"],
                     ["Customer tenant", r["tenant"]],
                     ["Prisma Access location", r.get("location") or "All locations"],
                     ["Overall assessment", level],
                     ["Prepared by", "Security operations team"],
                     ["Version", f"Draft of {date.today().isoformat()}"]], widths=[5, 11])
    para("Confidential: prepared for the customer's security team.", size=8.5, italic=True)
    doc.paragraphs[-1].runs[0].add_break(WD_BREAK.PAGE)

    # -- 1. executive summary -----------------------------------------------------------------
    doc.add_heading("1. Executive summary", level=1)
    para(why, bold_lead=f"Overall assessment: {level}. ")
    before = _month_before(c["trend"], r["date_from"][:7])
    prev_gaps = c["previous_gaps"]

    def was(value):
        return "-" if value is None else f"{value:,}"
    table(["Measure", "This month", "Month before", "Note"], [
        ["Threat logs", f"{k['logs']:,}", was(before and before["logs"]), ""],
        ["High/Critical events allowed", f"{k['high_allowed']:,}", was(before and before["high_allowed"]),
         "Reached the target (action alert/allow)"],
        ["High/Critical events blocked", f"{k['high_blocked']:,}", "-", ""],
        ["P1 cases (act now)", k["cases"]["P1"], was(before and before["cases"]["P1"]), ""],
        ["P2 cases (review)", k["cases"]["P2"], was(before and before["cases"]["P2"]), ""],
        ["Policy changes recommended", len(c["gaps"]), was(None if prev_gaps is None else len(prev_gaps)),
         "Month before: gaps detected"],
    ], widths=[5.5, 2.8, 2.8, 5.4])
    doc.add_heading("Key findings", level=2)
    bullets(r["key_points"] or ["No key finding recorded."])
    if r["narrative"].strip():
        doc.add_heading("Assessment", level=2)
        for line in r["narrative"].split("\n"):
            if line.strip():
                para(line)
    doc.add_heading("Top risks", level=2)
    risks = [f"{x['entity']}: {x['threat']} ({x['tier']}, {', '.join(x['actions']) or 'no action'})"
             for x in c["cases"][:3]]
    bullets(risks or ["No case was selected for this report."])
    doc.add_heading("Priority actions", level=2)
    bullets([f"{g['title']}: {g['recommendation']}" for g in c["gaps"][:3]] or ["No policy change is recommended."])

    # -- 2. threat landscape ------------------------------------------------------------------
    doc.add_heading("2. Threat landscape", level=1)
    if len(c["trend"]) > 1:
        chart(charts.trend(c["trend"]), "Figure: monthly trend of allowed High/Critical events and P1 + P2 cases")
        table(["Month", "Logs", "High/Crit. allowed", "P1", "P2", "False positive %", "Hours to verdict"],
              [[m["month"], f"{m['logs']:,}", f"{m['high_allowed']:,}", m["cases"]["P1"], m["cases"]["P2"],
                "-" if m["false_positive_rate"] is None else f"{m['false_positive_rate']}%",
                "-" if m["mttr_hours"] is None else m["mttr_hours"]] for m in c["trend"]])
    else:
        para("The month-over-month trend starts once two months of logs have been imported.", italic=True)
    chart(charts.categories(st["categories"]), "Figure: threat logs by category (red: allowed)")
    table(["Category", "Logs", "Cases", "Allowed logs"],
          [[x["category"], f"{x['logs']:,}", x["cases"], f"{x['allowed']:,}"] for x in st["categories"]])
    chart(charts.severity_action(st["severity_action"]), "Figure: threat logs by severity, blocked vs allowed")
    if st["mitre"]:
        doc.add_heading("Attacker techniques (MITRE ATT&CK)", level=2)
        table(["Technique", "Name", "Cases", "Logs"],
              [[m["technique"], m["name"], m["cases"], f"{m['logs']:,}"] for m in st["mitre"]])
    _rising_section(doc, c["rising"], para, table)
    busiest = _busiest_hours(st["hour_of_week"], top=5)
    if busiest:
        para(", ".join(f"{d} {h:02d}:00 ({n:,})" for d, h, n in busiest) + ".",
             bold_lead="Busiest hours (UTC): ")

    # -- 3. notable incidents -------------------------------------------------------------------
    doc.add_heading("3. Notable incidents", level=1)
    if not c["cases"]:
        para("No case was selected for this report.")
    for x in c["cases"]:
        doc.add_heading(f"{x['id']} · {x['tier']} · {x['entity']}", level=2)
        para(_what_happened(x, c["month"]), bold_lead="What happened: ")
        para(_impact(x), bold_lead="Impact: ")
        para(_why(x), bold_lead="Why this priority: ")
        if x["playbook"]:
            para("", bold_lead="Recommended actions:")
            for n, step in enumerate(x["playbook"], 1):  # numbered by hand: Word list numbering runs on across cases
                p = para(f"{n}. {step}")
                p.paragraph_format.left_indent, p.paragraph_format.first_line_indent = Cm(0.8), Cm(-0.5)
                p.paragraph_format.space_after = Pt(2)
        status = STATUS_LABEL.get(x["status"], x["status"])
        para(status + (f". Analyst note: {x['last_note']}" if x["last_note"] else "."), bold_lead="Status: ")
        if x["mitre"]:
            para(f"{x['mitre']} {x['mitre_name']}", bold_lead="MITRE ATT&CK: ", size=9)

    actions = [a for a in action_rows(c) if a["action"] != "No action"]
    if actions:
        doc.add_heading("Follow-up actions", level=2)
        para("One row per indicator. Block: add the target to a block list on Prisma Access. Clean host: the firewall "
             "already stopped the traffic, so check and clean the device. Investigate / Further review: confirm "
             "before acting. Tune policy: see section 5. The Excel workbook has the same list with filters.", size=9)
        table(["Action", "Target", "Case", "Already blocked"],
              [[a["action"], a["target"], a["case"], "Yes" if a["already_blocked"] else "No"] for a in actions],
              widths=[2.8, 8.5, 2.7, 3])

    # -- 4. exposure ----------------------------------------------------------------------------
    doc.add_heading("4. Exposure", level=1)
    if c["locations"]:
        doc.add_heading("Prisma Access locations", level=2)
        chart(charts.locations(c["locations"]), "Figure: threat logs by Prisma Access location (red: High/Critical allowed)")
        table(["Location", "Logs", "Users / hosts", "High/Crit. allowed", "P1", "P2"],
              [[s["location"], f"{s['logs']:,}", s["users"], f"{s['high_allowed']:,}", s["cases"]["P1"],
                s["cases"]["P2"]] for s in c["locations"]])
    doc.add_heading("Users and hosts", level=2)
    chart(charts.top_users(st["top_users"]), "Figure: users / hosts with the most threat logs")
    if st["inbound_targets"]:
        doc.add_heading("Systems attacked from the internet", level=2)
        table(["Target", "Attacking IPs", "Logs", "Allowed", "Most seen threat"],
              [[t["target"], t["attackers"], f"{t['logs']:,}", t["allowed"], t["top_threat"]]
               for t in st["inbound_targets"]])
    geo = c["geo"]
    if geo["inbound"] or geo["outbound_allowed"]:
        doc.add_heading("Countries", level=2)
        para("Countries come from the firewall's location data. VPNs, proxies and cloud hosting make them a hint "
             "rather than proof of who is behind the traffic.", size=9, italic=True)
        chart(charts.countries(geo["inbound"], countries.name, "Source countries of attacks from the internet"),
              "Figure: inbound attacks by source country")
        chart(charts.countries(geo["outbound_allowed"], countries.name,
                               "Destination countries of allowed threat traffic"),
              "Figure: allowed outbound threat traffic by destination country")

    # -- 5. recommendations --------------------------------------------------------------------
    doc.add_heading("5. Recommendations", level=1)
    if not c["gaps"]:
        para("No policy change is recommended for this period.")
    else:
        table(["Priority", "Finding", "Recommendation", "Effort", "Expected effect", "Expected reduction", "Owner"],
              [[g["severity"], f"{g['id']}: {g['title']}", g["recommendation"], g["effort"], g["effect"],
                reduction_text(g["reduction"]), "Firewall team"] for g in c["gaps"]],
              widths=[1.5, 2.8, 4.6, 1.3, 2.8, 2.6, 1.4])
        para(reduction_text(c["reduction"]) + ". A log covered by several changes is counted once.",
             bold_lead="If the selected changes had been in place this month: ")
        for g in c["gaps"]:
            doc.add_heading(f"{g['id']}: {g['title']}", level=3)
            para(g["evidence"], bold_lead="Evidence: ")
            if g["rules"]:
                para(", ".join(g["rules"]), bold_lead="Rules involved: ")
            for item in g.get("locations", [])[:5]:
                para(f"{item['threat']}: allowed at {', '.join(item['allowed_at'])}, blocked at "
                     f"{', '.join(item['blocked_at'])}", size=9)

    # -- 6. follow-up ------------------------------------------------------------------------------
    doc.add_heading("6. Follow-up on previous recommendations", level=1)
    prev = c["previous_gaps"]
    if prev is None:
        para("There are no logs for the month before, so there is nothing to follow up yet.")
    elif not prev:
        para("No policy gap was found the month before.")
    else:
        now_ids = {g["id"] for g in c["all_gaps"]}  # detected this month, selected for the report or not
        table(["Gap", "Finding last month", "Status this month"],
              [[g["id"], g["title"], "Still seen" if g["id"] in now_ids else "No longer seen"] for g in prev],
              widths=[1.5, 10, 5.5])
        para("\"No longer seen\" means the pattern did not appear in this month's logs: the policy was changed or the "
             "traffic stopped. Confirm with the firewall team which one.", size=9, italic=True)

    late = [a for a in action_rows(c) if a["still_allowed"]]
    if late:
        doc.add_heading("Blocks not yet in effect", level=2)
        table(["Target", "Case", "Follow-up"], [[a["target"], a["case"], a["follow_up"]] for a in late],
              widths=[7, 2.7, 7.3])

    # -- appendices --------------------------------------------------------------------------------
    doc.add_heading("Appendix A. Indicators of compromise", level=1)
    iocs = [[x["id"], i["type"], i["value"], _verdict(i), ", ".join((i.get("enrichment") or {}).get("flagged_by", []))]
            for x in c["cases"] for i in x["iocs"]]
    if iocs:
        table(["Case", "Type", "Indicator", "Verdict", "Flagged by"], iocs, widths=[2.4, 1.6, 7, 2.2, 3.3])
    else:
        para("No public indicator in the selected cases.")
    doc.add_heading("Appendix B. Methodology", level=1)
    for p in METHODOLOGY:
        para(p)
    doc.add_heading("Appendix C. Glossary", level=1)
    table(["Term", "Meaning"], GLOSSARY, widths=[4, 12.5])

    footer = sec.footer.paragraphs[0]
    footer.text = f"{r['title']} · Page "
    page_field(footer)
    for run in footer.runs:
        run.font.size = Pt(8)
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


RISING_ROWS = 5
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


def _rising_section(doc, rising: dict, para, table) -> None:
    """Techniques and threat names that grew compared with the month before (Insights shows the full lists)."""
    doc.add_heading("Rising this month", level=2)
    if rising["previous"] is None:
        para("Techniques and threats are compared with the month before once two months of logs have been imported.",
             italic=True)
        return

    def change(x):
        return "New this month" if x["new"] else f"+{x['change']:,} ({x['change_pct']:+.0f}%)"
    up = [[f"{t['technique']} {t['name']}", f"{t['logs']:,}", f"{t['previous_logs']:,}", change(t)]
          for t in rising["techniques"] if t["change"] > 0][:RISING_ROWS]
    up += [[t["threat"], f"{t['logs']:,}", f"{t['previous_logs']:,}", change(t)]
           for t in rising["threats"] if t["change"] > 0][:RISING_ROWS]
    if not up:
        para("No attacker technique or threat grew compared with the month before.")
        return
    table(["Technique / threat", "Logs this month", "Month before", "Change"], up, widths=[9, 2.5, 2.5, 2.5])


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
