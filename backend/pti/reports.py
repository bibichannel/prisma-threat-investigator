"""Monthly customer report: an editable draft, rendered as PDF (executive page + appendix) and Excel.

All report text is English. The draft keeps the analyst's choices (which cases and gaps go in, key findings,
narrative) so a report can be reworked and exported again.
"""
from __future__ import annotations

import calendar
import io
import json
import re
from datetime import date
from xml.sax.saxutils import escape

from . import cases, countries, enrich, gaps, insights, stats, verdicts
from .period import Period

PRESELECT_TIERS = ("P1", "P2")
PRESELECT_LIMIT = 25
EXCLUDED_STATUSES = ("false_positive", "risk_accepted")
EXEC_TOP_CASES = 5
EXEC_TOP_GAPS = 3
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
    found = gaps.detect(con, tenant, date_from, date_to, location)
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


# ---- content shared by PDF and Excel -----------------------------------------------------------

def content(con, report: dict) -> dict:
    tenant, dfrom, dto, loc = report["tenant"], report["date_from"], report["date_to"], report.get("location")
    detail = []
    for cid in report["case_ids"]:
        c = cases.get_case(con, cid)
        if not c:
            continue
        enrich.attach(con, c["iocs"])
        notes = [e["note"] for e in verdicts.events(con, cid) if e.get("note")]
        c["last_note"] = notes[-1] if notes else ""
        detail.append(c)
    order = {"P1": 0, "P2": 1, "P3": 2}
    detail.sort(key=lambda c: (order.get(c["tier"], 3), -c["score"]))
    selected_gaps = [g for g in gaps.detect(con, tenant, dfrom, dto, loc) if g["id"] in report["gap_ids"]]
    sites = insights.locations(con, tenant, dfrom, dto)
    return {"report": report, "cases": detail, "gaps": selected_gaps,
            "stats": stats.period_stats(con, tenant, dfrom, dto, loc), "month": _month_name(dfrom),
            "trend": [m for m in insights.trend(con, tenant, loc) if m["month"] <= dfrom[:7]],
            "locations": [s for s in sites if not loc or s["location"] == loc],
            "geo": insights.geo(con, tenant, dfrom, dto, loc)}


STATUS_LABEL = {"new": "Open", "investigating": "Investigating", "tp_resolved": "Resolved (true positive)",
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
    sheet(ws, ["Case", "Priority", "User / host", "Threat", "Category", "Severity", "Action", "Logs", "First seen",
               "Last seen", "MITRE ATT&CK", "Status", "Analyst note", "Why this priority", "Recommended actions"],
          [[k["id"], k["tier"], k["entity"], k["threat"], k["category"], k["top_severity"], ", ".join(k["actions"]),
            k["log_count"], _day(k["first_ts"]), _day(k["last_ts"]), f"{k['mitre']} {k['mitre_name']}".strip(),
            STATUS_LABEL.get(k["status"], k["status"]), k["last_note"], k["reason"], "\n".join(k["playbook"])]
           for k in c["cases"]],
          [13, 9, 26, 34, 18, 10, 14, 8, 17, 17, 30, 18, 30, 40, 60])
    sheet(wb.create_sheet("IOCs"), ["Case", "Type", "Indicator", "Verdict", "Flagged by", "Details"],
          [[k["id"], i["type"], i["value"], _verdict(i), ", ".join((i.get("enrichment") or {}).get("flagged_by", [])),
            _sources_text(i)] for k in c["cases"] for i in k["iocs"]],
          [13, 9, 46, 13, 30, 80])
    sheet(wb.create_sheet("Policy changes"), ["Gap", "Severity", "Finding", "Evidence", "Recommendation",
                                              "Rules involved", "Logs", "Users / hosts", "Example cases"],
          [[g["id"], g["severity"], g["title"], g["evidence"], g["recommendation"], ", ".join(g["rules"]), g["logs"],
            g["users"], ", ".join(g["case_ids"])] for g in c["gaps"]],
          [7, 10, 40, 50, 70, 30, 10, 12, 30])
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


def _verdict(ioc: dict) -> str:
    if ioc.get("shareable") is False:
        return "internal"
    e = ioc.get("enrichment")
    return e["verdict"] if e else "not checked"


def _sources_text(ioc: dict) -> str:
    e = ioc.get("enrichment") or {}
    return "\n".join(f"{s['label']}: {s['error'] or s['summary'] or ''}" for s in e.get("sources", []))


# ---- PDF ---------------------------------------------------------------------------------------------

def _plain(text) -> str:
    """Characters the built-in PDF fonts can draw (report text is English)."""
    s = str(text if text is not None else "")
    s = s.replace("→", "->").replace("×", "x").replace("…", "...").replace("–", "-").replace("—", "-")
    return s.encode("latin-1", "replace").decode("latin-1")


def _t(text) -> str:
    """Escaped for reportlab paragraphs."""
    return escape(_plain(text))


def to_pdf(c: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
                                    TableStyle)

    r, st = c["report"], c["stats"]
    base = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=base["BodyText"], fontSize=9.5, leading=13)
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=10)
    h1 = ParagraphStyle("h1", parent=base["Title"], fontSize=17, leading=21, alignment=0, spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=base["Heading2"], fontSize=12.5, spaceBefore=10, spaceAfter=4,
                        textColor=colors.HexColor("#1F3A5F"))
    h3 = ParagraphStyle("h3", parent=base["Heading3"], fontSize=10.5, spaceBefore=6, spaceAfter=2)
    navy, grid = colors.HexColor("#1F3A5F"), colors.HexColor("#C9D3DF")

    def table(rows, widths, header=True):
        data = [[Paragraph(_t(v), small) for v in row] for row in rows]
        t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1 if header else 0)
        style = [("GRID", (0, 0), (-1, -1), 0.4, grid), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
        if header:
            style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EEF5"))]
        t.setStyle(TableStyle(style))
        return t

    k = st["kpis"]
    story = [Paragraph(_t(r["title"]), h1),
             Paragraph(_t(f"Period {r['date_from']} to {r['date_to']} · Tenant {r['tenant']} · Prisma Access"), small),
             Spacer(1, 6), Paragraph("Executive summary", h2)]
    kpi = Table([[Paragraph(f"<b>{_t(v)}</b><br/>{_t(label)}", body) for label, v in (
        ("threat logs", f"{k['logs']:,}"), ("P1 cases (act now)", k["cases"]["P1"]),
        ("P2 cases (review)", k["cases"]["P2"]), ("High/Crit. allowed", f"{k['high_allowed']:,}"),
        ("policy gaps", len(c["gaps"])))]], colWidths=[34 * mm] * 5)
    kpi.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("BOX", (0, 0), (-1, -1), 0.6, navy), ("INNERGRID", (0, 0), (-1, -1), 0.4, grid),
                             ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F4F7FA"))]))
    story += [kpi]
    change = _month_change(c["trend"])
    if change:
        story += [Spacer(1, 3), Paragraph(_t(change), small)]
    story += [Paragraph("Key findings", h3)]
    story += [Paragraph(f"• {_t(p)}", body) for p in r["key_points"]]
    if r["narrative"].strip():
        story += [Paragraph("Assessment", h3)]
        story += [Paragraph(_t(p), body) for p in r["narrative"].split("\n") if p.strip()]
    if c["cases"]:
        story += [Paragraph("Top cases", h3),
                  table([["Case", "Priority", "User / host", "Threat", "Status"]] +
                        [[x["id"], x["tier"], x["entity"], x["threat"], STATUS_LABEL.get(x["status"], x["status"])]
                         for x in c["cases"][:EXEC_TOP_CASES]], [24, 16, 44, 66, 30])]
    if c["gaps"]:
        story += [Paragraph("Recommendations", h3)]
        story += [Paragraph(f"• <b>{_t(g['title'])}.</b> {_t(g['recommendation'])}", body)
                  for g in c["gaps"][:EXEC_TOP_GAPS]]

    story += [PageBreak(), Paragraph("Appendix", h1)]
    story += [Paragraph("A. Cases", h2)]
    if not c["cases"]:
        story += [Paragraph("No case selected for this report.", body)]
    for x in c["cases"]:
        block = [Paragraph(_t(f"{x['id']} · {x['tier']} · {x['entity']} · {x['threat']}"), h3),
                 Paragraph(_t(f"{x['category']} · severity {x['top_severity']} · action {', '.join(x['actions'])} · "
                              f"{x['log_count']:,} logs · {_day(x['first_ts'])} to {_day(x['last_ts'])} · "
                              f"MITRE {x['mitre']} {x['mitre_name']}"), small),
                 Paragraph(f"<b>Why:</b> {_t(x['reason'])}", body),
                 Paragraph(f"<b>Status:</b> {_t(STATUS_LABEL.get(x['status'], x['status']))}"
                           + (f" - {_t(x['last_note'])}" if x["last_note"] else ""), body)]
        if x["playbook"]:
            steps = " ".join(f"{n}) {step}" for n, step in enumerate(x["playbook"], 1))
            block += [Paragraph("<b>Recommended actions:</b> " + _t(steps), body)]
        story += [KeepTogether(block)]
    iocs = [[x["id"], i["type"], i["value"], _verdict(i), ", ".join((i.get("enrichment") or {}).get("flagged_by", []))]
            for x in c["cases"] for i in x["iocs"]]
    story += [Paragraph("B. Indicators of compromise", h2)]
    story += [table([["Case", "Type", "Indicator", "Verdict", "Flagged by"]] + iocs, [24, 14, 80, 22, 40])] if iocs \
        else [Paragraph("No public indicator in the selected cases.", body)]
    story += [Paragraph("C. Recommended policy changes", h2)]
    if not c["gaps"]:
        story += [Paragraph("No policy change recommended for this period.", body)]
    for g in c["gaps"]:
        story += [KeepTogether([
            Paragraph(_t(f"{g['id']} ({g['severity']}): {g['title']}"), h3),
            Paragraph(f"<b>Evidence:</b> {_t(g['evidence'])}", body),
            Paragraph(f"<b>Recommendation:</b> {_t(g['recommendation'])}", body),
            Paragraph(f"<b>Rules involved:</b> {_t(', '.join(g['rules']) or '-')}", body)])]
    story += [Paragraph("D. Statistics", h2), Paragraph("Threat categories", h3),
              table([["Category", "Logs", "Cases", "Allowed logs"]] +
                    [[x["category"], f"{x['logs']:,}", x["cases"], x["allowed"]] for x in st["categories"]],
                    [80, 30, 30, 30])]
    if st["mitre"]:
        story += [Paragraph("MITRE ATT&amp;CK techniques", h3),
                  table([["Technique", "Name", "Cases", "Logs"]] +
                        [[m["technique"], m["name"], m["cases"], f"{m['logs']:,}"] for m in st["mitre"]],
                        [26, 94, 25, 25])]
    if st["top_users"]:
        story += [Paragraph("Top users / hosts", h3),
                  table([["User / host", "Logs", "Share"]] +
                        [[u["entity"], f"{u['logs']:,}", f"{100 * u['logs'] / max(1, k['logs']):.1f}%"]
                         for u in st["top_users"]], [110, 30, 30])]
    busiest = _busiest_hours(st["hour_of_week"])
    if busiest:
        story += [Paragraph("Busiest hours (UTC)", h3),
                  table([["Day", "Hour", "Logs"]] + [[d, f"{h:02d}:00", f"{n:,}"] for d, h, n in busiest], [50, 40, 40])]
    if len(c["trend"]) > 1:
        story += [KeepTogether([Paragraph("Trend", h3),
                  table([["Month", "Logs", "High/Crit. allowed", "P1", "P2", "False positive %", "Hours to verdict"]] +
                        [[m["month"], f"{m['logs']:,}", f"{m['high_allowed']:,}", m["cases"]["P1"], m["cases"]["P2"],
                          "-" if m["false_positive_rate"] is None else f"{m['false_positive_rate']}%",
                          "-" if m["mttr_hours"] is None else m["mttr_hours"]] for m in c["trend"]],
                        [22, 24, 28, 16, 16, 30, 30])])]
    if c["locations"]:
        story += [KeepTogether([Paragraph("Prisma Access locations", h3),
                  table([["Location", "Logs", "Users / hosts", "High/Crit. allowed", "P1", "P2"]] +
                        [[s["location"], f"{s['logs']:,}", s["users"], f"{s['high_allowed']:,}", s["cases"]["P1"],
                          s["cases"]["P2"]] for s in c["locations"]], [60, 24, 24, 30, 16, 16])])]
    geo = c["geo"]
    if geo["inbound"]:
        story += [KeepTogether([Paragraph("Countries attacking from the internet", h3),
                  table([["Country", "Logs", "Attacking IPs", "Allowed"]] +
                        [[countries.name(g["country"]), f"{g['logs']:,}", g["sources"], g["allowed"]]
                         for g in geo["inbound"][:15]], [70, 30, 35, 35])])]
    if geo["outbound_allowed"]:
        story += [KeepTogether([Paragraph("Countries reached by allowed threat traffic", h3),
                  table([["Country", "Logs", "Users / hosts", "High/Critical"]] +
                        [[countries.name(g["country"]), f"{g['logs']:,}", g["users"], g["high"]]
                         for g in geo["outbound_allowed"][:15]], [70, 30, 35, 35])])]
    story += [Paragraph("Severity x action", h3),
              table([["Severity", "Action", "Logs"]] +
                    [[x["severity"], x["action"], f"{x['logs']:,}"] for x in st["severity_action"]], [50, 50, 40])]
    story += [Paragraph("E. Methodology", h2)] + [Paragraph(_t(p), body) for p in METHODOLOGY]

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.grey)
        canvas.drawString(18 * mm, 10 * mm, _plain(r["title"])[:110])
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    out = io.BytesIO()
    SimpleDocTemplate(out, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                      bottomMargin=18 * mm, title=r["title"], author="Prisma Threat Investigator").build(
        story, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue()


def _month_change(trend: list[dict]) -> str:
    """One line comparing the report month with the month before."""
    if len(trend) < 2:
        return ""
    now, before = trend[-1], trend[-2]

    def diff(label, a, b):
        if b == 0:
            return f"{label} {a:,} (none the month before)"
        return f"{label} {a:,} ({'+' if a >= b else ''}{round(100 * (a - b) / b)}% vs {before['month']})"
    parts = [diff("High/Critical allowed", now["high_allowed"], before["high_allowed"]),
             diff("P1 cases", now["cases"]["P1"], before["cases"]["P1"])]
    fixed = sorted(set(before["gaps"]) - set(now["gaps"]))
    if fixed:
        parts.append(f"policy gaps no longer seen: {', '.join(fixed)}")
    return "Compared with the month before: " + "; ".join(parts) + "."


def filename(report: dict, ext: str, anonymised: bool = False) -> str:
    who = "customer" if anonymised else report["tenant"]
    site = f"-{report['location']}" if report.get("location") and not anonymised else ""
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", f"threat-report-{who}{site}-{report['date_from'][:7]}")
    return f"{safe}{'-anonymised' if anonymised else ''}.{ext}"
