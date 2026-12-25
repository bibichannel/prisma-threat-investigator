"""The workbook that goes with the Word report: every finding, case, indicator and log behind it, so the customer can
check the report and track the actions (#44).

Only tables, links, filters and one drop-down: no dynamic-array formulas, so it opens in older Excel, on a Mac and in
LibreOffice. Values come from logs, which an attacker can influence, so text is always written as text, never as a
formula.
"""
from __future__ import annotations

import io

from . import countries
from .findings import STATES, listed
from .reports import (LOG_COLUMNS, LOGS_IN_FILE, LOGS_PER_CASE, REDUCTION_COLUMNS, REDUCTION_KEYS, clean,
                      period_label)
from .verdicts import OPEN

NAVY, INPUT, LINK, RED = "1F3A5F", "EEF1F5", "1F5FBF", "F9DEDC"
WHO = 10  # users named per indicator; the Cases sheet has them all
HEAD = 4  # header row of every sheet; the data starts below it
PROGRESS = ("Not started", "In progress", "Done", "Will not do")
STATUS_LABEL = {"new": "Under review", "investigating": "Under review", "tp_resolved": "Confirmed threat",
                "risk_accepted": "Risk accepted"}
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]

METHODOLOGY = [
    ("Cases", "Threat logs exported from Strata Logging Service are grouped into cases by user or host, threat "
              "category and threat. Traffic from the internet is grouped by the target address."),
    ("Findings", "Cases with the same cause are one finding: one user with several malicious domains, one domain "
                 "looked up by several users, traffic that falls under one policy gap, outbound traffic that was let "
                 "through, and the rest per category. P3 cases are included when they hold High/Critical threats."),
    ("P1 (act now)", "Command-and-control, malware, phishing, crypto-mining and hacking-tool categories, WildFire "
                     "malware, or High/Critical threats that were allowed. Blocked inbound attacks are not P1."),
    ("P2 (review)", "Proxy/VPN avoidance, grayware, dynamic DNS, brute force, exploit attempts; blocked inbound "
                    "High/Critical attacks seen at least 3 times; or anything repeated 50 times or more."),
    ("P3", "Everything else, reported as statistics only, except High/Critical threats and traffic that was let "
           "through, which are listed with the findings. A case whose indicator was blocked in one place but allowed "
           "in another is raised to P1 (allowed side) or P2 (blocked side)."),
    ("Threat intelligence", "Public IPs, external domains, URLs and file hashes are checked against VirusTotal, "
                            "AbuseIPDB, AlienVault OTX, abuse.ch, GreyNoise, Shodan InternetDB, RDAP and IPinfo. User "
                            "names and internal addresses are never sent to these services."),
]
GLOSSARY = [
    ("Let through", "The firewall recorded the threat but did not stop it (action alert or allow)."),
    ("Stopped", "The firewall blocked, dropped or reset the traffic, or sinkholed the lookup."),
    ("Sinkhole", "A DNS query for a malicious domain was answered with a harmless address, so the connection failed."),
    ("Prisma Access location", "Where the traffic entered Prisma Access: a mobile-user region, a remote network "
                               "(branch) or a service connection (data centre)."),
    ("Indicator", "An IP address, domain, URL or file hash tied to a threat."),
    ("MITRE ATT&CK", "A public catalogue of attacker techniques, used to describe what a threat tries to do."),
    ("Time to verdict", "Hours from the import that first showed a case to the analyst's decision."),
]


def _time(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M") if value else ""


def outcome(c: dict) -> str:
    if c["allowed"]:
        return "Let through" if c["allowed"] == c["logs"] else f"{c['allowed']:,} of {c['logs']:,} let through"
    return "Stopped at DNS (sinkhole)" if c["actions"] == ["sinkhole"] else "Stopped"


def follow_up(indicator: dict, actions_of: dict[str, list[str]]) -> str:
    """What the customer does about an indicator: a block or an analyst's own choice by name, else the action of its
    finding, so the sheet never asks for something the report does not."""
    own = [r["action"] for r in indicator["rows"] if r["action"] == "Block" or r["by_hand"]]
    named = [a for a in dict.fromkeys(own) if a != "No action"]
    refs = sorted({a for r in indicator["rows"] for a in actions_of.get(r["case"], [])})
    late = next((r["still_allowed"] for r in indicator["rows"] if r["still_allowed"]), None)
    text = ", ".join([*named, *(f"see {a}" for a in refs)]) or "No action"
    return text + (f". Block recommended {late['since']}, still let through ({late['logs']:,} logs since)" if late else "")


def _verdict(case: dict) -> str:
    if case["status"] in OPEN and not case["open"]:
        return "Stopped, no review needed"
    return STATUS_LABEL.get(case["status"], case["status"])


def render(c: dict) -> bytes:
    from openpyxl import Workbook
    from openpyxl.formatting.rule import FormulaRule
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
    from openpyxl.worksheet.datavalidation import DataValidation

    wb = Workbook()
    wb.properties.creator, wb.properties.title = "", c["report"]["title"]
    wb.remove(wb.active)
    line, wrap = Border(bottom=Side(style="thin", color="D5DCE5")), Alignment(wrap_text=True, vertical="top")
    head_font, head_fill = Font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor=NAVY)

    def put(ws, row, col, value):
        cell = ws.cell(row, col)
        if isinstance(value, str):
            # some firewall threat names end with a comma; a text shared with Word need not name this file
            text = clean(value).rstrip(", ").replace("Excel, sheet ", "sheet ")
            cell.value = text[:32767]          # the most a cell holds
            cell.data_type = "s"               # "=..." from a log stays text
        else:
            cell.value = value
        return cell

    def sheet(name, sub, header, rows, widths, inputs=(), plain=False):
        """A titled table with filters; `inputs` are the columns the customer fills in; `plain` skips the cell
        styles, which would make a big sheet slow to write and open."""
        ws = wb.create_sheet(name)
        put(ws, 1, 1, name).font = Font(bold=True, size=14, color=NAVY)
        put(ws, 2, 1, sub).font = Font(italic=True, color="666666")
        ws.sheet_view.showGridLines = plain
        for i, (h, w) in enumerate(zip(header, widths), 1):
            cell = put(ws, HEAD, i, h)
            cell.font, cell.fill, cell.alignment = head_font, head_fill, Alignment(wrap_text=True, vertical="center")
            ws.column_dimensions[get_column_letter(i)].width = w
        for n, values in enumerate(rows, HEAD + 1):
            for i, v in enumerate(values, 1):
                cell = put(ws, n, i, v)
                if not plain:
                    cell.alignment, cell.border = wrap, line
                    if i in inputs:
                        cell.fill = PatternFill("solid", fgColor=INPUT)
        ws.freeze_panes = ws.cell(HEAD + 1, 1)
        if rows:
            ws.auto_filter.ref = f"A{HEAD}:{get_column_letter(len(header))}{HEAD + len(rows)}"
        ws.page_setup.orientation, ws.page_setup.fitToWidth, ws.page_setup.fitToHeight = "landscape", 1, 0
        ws.sheet_properties.pageSetUpPr.fitToPage = True
        return ws

    def link(ws, row, col, target, to_row=HEAD + 1):
        cell = ws.cell(row, col)
        cell.hyperlink = f"#'{target}'!A{to_row}"
        cell.font = Font(color=LINK, underline="single")

    found, cases, st = c["findings"], c["cases"], c["stats"]
    finding_row = {f["id"]: HEAD + 1 + i for i, f in enumerate(found)}
    finding_of = {i: f["id"] for f in found for i in f["case_ids"]}
    logs = c.get("logs", [])
    first_log, in_file = {}, {}
    for n, x in enumerate(logs, HEAD + 1):
        first_log.setdefault(x["case"], n)
        in_file[x["case"]] = in_file.get(x["case"], 0) + 1

    guide = [("Actions", "What we ask you to do. The grey columns are yours to fill in."),
             ("Findings", "The findings of the Word report, with everything in numbers."),
             ("Cases", "Every case behind the findings. Filter by finding; Logs → jumps to the evidence."),
             ("Indicators", "Each domain, address, URL or file once: who contacted it and what threat intelligence says."),
             ("Evidence logs", "The logs behind each case. Red rows were let through."),
             ("Policy changes", "The evidence behind each policy change and what it would have stopped."),
             ("Statistics", "The month in numbers."), ("Trend", "Month by month."),
             ("Locations", "Per Prisma Access location."), ("Countries", "Where traffic came from and went to."),
             ("Guide", "How cases and priorities are made, and what the terms mean.")]
    ws = sheet("Start here", f"{c['report']['title']} · {period_label(c)}. Goes with the Word report.",
               ["Sheet", "What it is for"], guide, [20, 95])
    for i, (name, _) in enumerate(guide):
        link(ws, HEAD + 1 + i, 1, name)

    actions = sorted((a for f in found for a in f["actions"]), key=lambda a: a["id"])
    ws = sheet("Actions", "The grey columns are yours to fill in.",
               ["Action", "Priority", "What to do", "Done when", "Finding", "Owner", "Status", "Due date", "Comment"],
               [[a["id"], a["priority"], a["text"], a["done"], a["finding"], "", PROGRESS[0], "", ""] for a in actions],
               [9, 9, 64, 44, 10, 18, 14, 13, 30], inputs=(6, 7, 8, 9))
    for i, a in enumerate(actions):
        link(ws, HEAD + 1 + i, 5, "Findings", finding_row[a["finding"]])
    if actions:
        choice = DataValidation(type="list", formula1=f'"{",".join(PROGRESS)}"', allow_blank=True)
        ws.add_data_validation(choice)
        choice.add(f"G{HEAD + 1}:G{HEAD + len(actions)}")

    sheet("Findings", "Same wording as the Word report, which explains the most important ones.",
          ["Finding", "Priority", "Title", "What we saw", "What it means", "State", "Actions", "Cases", "Under review",
           "Users / devices", "Events", "Let through", "In Word"],
          [[f["id"], f["priority"], f["title"], f["what"], f["meaning"], STATES[f["state"]],
            ", ".join(a["id"] for a in f["actions"]), len(f["case_ids"]), f["open_cases"], f["users"], f["logs"],
            f["allowed"], "Explained" if f["placement"] == "word" else "One line"] for f in found],
          [9, 9, 34, 56, 56, 20, 12, 8, 9, 10, 9, 9, 11])

    listed_cases = [cases[i] for f in found for i in f["case_ids"]]
    ws = sheet("Cases", "Figures count the report period; the (ever) columns count the whole history of the case.",
               ["Finding", "Case", "Priority", "User / host", "Threat", "Category", "Severity", "Outcome", "Logs",
                "First seen", "Last seen", "Verdict", "Analyst note", "MITRE ATT&CK", "First seen (ever)",
                "Logs (ever)", "Evidence"],
               [[finding_of[x["id"]], x["id"], x["tier"], x["entity"], x["threat"], x["category"], x["severity"],
                 outcome(x), x["logs"], _time(x["first_ts"]), _time(x["last_ts"]),
                 _verdict(x), x["note"], f"{x['mitre']} {x['mitre_name']}".strip(),
                 _time(x["ever_first"]), x["ever_logs"],
                 (f"Logs → (newest {in_file[x['id']]:,})" if in_file.get(x["id"], 0) < x["logs"] else "Logs →")
                 if x["id"] in in_file else ""] for x in listed_cases],
               [9, 14, 9, 26, 30, 16, 12, 24, 8, 17, 17, 22, 70, 26, 17, 10, 16])
    for i, x in enumerate(listed_cases, HEAD + 1):
        link(ws, i, 1, "Findings", finding_row[finding_of[x["id"]]])
        if x["id"] in first_log:
            link(ws, i, 17, "Evidence logs", first_log[x["id"]])

    actions_of = {i: [a["id"] for a in f["actions"]] for f in found for i in f["case_ids"]}
    sheet("Indicators", "Each public indicator once. Internal hosts and addresses are not listed.",
          ["Indicator", "Type", "Verdict", "Flagged by", "Follow-up", "Already stopped", "Logs", "Users / hosts", "Who",
           "Findings", "Threat intelligence"],
          [[i["value"], i["type"], i["verdict"], ", ".join(i["flagged_by"]), follow_up(i, actions_of),
            "No" if i["allowed"] else "Yes", i["logs"], len({r["entity"] for r in i["rows"]}),
            listed(sorted({r["entity"] for r in i["rows"]}), limit=WHO),
            ", ".join(sorted({finding_of[r["case"]] for r in i["rows"]})), "\n".join(i["sources"])]
           for i in c["indicators"]],
          [36, 9, 12, 26, 26, 10, 9, 9, 60, 12, 60])

    ws = sheet("Evidence logs", f"The newest {LOGS_PER_CASE:,} logs of each case at most, {LOGS_IN_FILE:,} in all. "
                                "The Cases sheet has the full count.",
               ["Finding", "Case", *LOG_COLUMNS.values()],
               [[finding_of[x["case"]], x["case"],
                 *(x[k].strftime("%Y-%m-%d %H:%M:%S") if k == "ts" and x[k] else x[k] for k in LOG_COLUMNS)]
                for x in logs],
               [9, 14, 20, 12, 12, 34, 24, 26, 26, 8, 16, 40, 28, 24, 14], plain=True)
    if logs:
        ws.conditional_formatting.add(
            f"A{HEAD + 1}:O{HEAD + len(logs)}",
            FormulaRule(formula=[f'OR($E{HEAD + 1}="alert",$E{HEAD + 1}="allow")'],
                        fill=PatternFill("solid", bgColor=RED)))

    action_of_gap = {g: a["id"] for a in actions for g in a["gaps"]}
    by_effect = sorted(c["gaps"], key=lambda g: (-g["reduction"]["high_allowed"], -g["reduction"]["allowed"], g["id"]))
    total = ([["All of them (each log once)", *[""] * 10, *(c["reduction"][k] for k in REDUCTION_KEYS)]]
             if c["gaps"] else [])
    sheet("Policy changes", "Sorted by how many let-through events each change stops.",
          ["Gap", "Action", "Finding", "Evidence", "Recommendation", "Effort", "Expected effect", "Rules involved",
           "Logs", "Users / hosts", "Example cases", *REDUCTION_COLUMNS],
          [[g["id"], action_of_gap.get(g["id"], ""), g["title"], g["evidence"], g["recommendation"], g["effort"],
            g["effect"], ", ".join(g["rules"]), g["logs"], g["users"], ", ".join(g["case_ids"]),
            *(g["reduction"][k] for k in REDUCTION_KEYS)] for g in by_effect] + total,
          [9, 9, 40, 50, 70, 10, 45, 30, 10, 12, 30, 14, 14, 16, 14])

    k = st["kpis"]
    rows = [["Threat events", k["logs"]], ["High/Critical let through", k["high_allowed"]],
            ["High/Critical stopped", k["high_blocked"]], *[[f"{t} cases", k["cases"][t]] for t in ("P1", "P2", "P3")],
            [], ["Kind", "Stopped", "Let through"], *[[x["kind"], x["stopped"], x["allowed"]] for x in c["kinds"]],
            [], ["Category", "Logs", "Cases", "Let through"],
            *[[x["category"], x["logs"], x["cases"], x["allowed"]] for x in st["categories"]],
            [], ["MITRE technique", "Logs", "Cases", "Name"],
            *[[m["technique"], m["logs"], m["cases"], m["name"]] for m in st["mitre"]],
            [], ["Top user / host", "Logs"], *[[u["entity"], u["logs"]] for u in st["top_users"]],
            [], ["System attacked from the internet", "Logs", "Attacking IPs", "Let through", "Most seen threat"],
            *[[t["target"], t["logs"], t["attackers"], t["allowed"], t["top_threat"]] for t in st["inbound_targets"]],
            [], ["Severity", "Logs", "Action"], *[[x["severity"], x["logs"], x["action"]] for x in st["severity_action"]],
            [], ["Weekday (UTC hours 0-23 →)", *range(24)],
            *[[DAYS[d], *row] for d, row in enumerate(st["hour_of_week"])]]
    ws = sheet("Statistics", "The month in numbers.", ["Measure", "Value"], rows, [42, 12])
    ws.auto_filter.ref = None  # several small tables, not one list
    for col, width in (("C", 14), ("D", 14)):
        ws.column_dimensions[col].width = width
    for n, row in enumerate(rows):
        if not row and n + 1 < len(rows):
            for i in range(1, len(rows[n + 1]) + 1):
                ws.cell(HEAD + 2 + n, i).font = Font(bold=True, color=NAVY)

    rising = c["rising"] if c["before"] else {"techniques": [], "threats": []}  # else all is "New"
    up = [[f"{t['technique']} {t['name']}", t["logs"], t["previous_logs"], t["change"], "New" if t["new"] else ""]
          for t in rising["techniques"] if t["change"] > 0]
    up += [[t["threat"], t["logs"], t["previous_logs"], t["change"], "New" if t["new"] else ""]
           for t in rising["threats"] if t["change"] > 0]
    trend = [[m["month"], m["logs"], m["high_allowed"], m["cases"]["P1"], m["cases"]["P2"], m["decided"],
              m["false_positive_rate"], m["mttr_hours"], ", ".join(m["gaps"])] for m in c["trend"]]
    ws = sheet("Trend", "Month by month, then what grew compared with the month before.",
               ["Month", "Threat logs", "High/Critical let through", "P1 cases", "P2 cases", "Cases decided",
                "False positive %", "Median hours to verdict", "Policy gaps"],
               trend + ([[], ["Rising this month", "Logs", "Month before", "Change", "New"], *up] if up else []),
               [46, 12, 14, 10, 10, 12, 14, 16, 24])
    ws.auto_filter.ref = None

    sheet("Locations", "Per Prisma Access location.",
          ["Prisma Access location", "Threat logs", "Users / hosts", "High/Critical let through",
           "High/Critical stopped", "Let through %", "P1 cases", "P2 cases"],
          [[s["location"], s["logs"], s["users"], s["high_allowed"], s["high_blocked"], s["allowed_pct"],
            s["cases"]["P1"], s["cases"]["P2"]] for s in c["locations"]], [30, 12, 12, 14, 14, 12, 10, 10])
    geo = c["geo"]
    sheet("Countries", "From the firewall's location data. VPNs and cloud hosting make a country a hint, not proof.",
          ["Direction", "Country", "Code", "Logs", "Sources / users", "Let through (inbound) / High (outbound)"],
          [["Inbound attacks", countries.name(g["country"]), g["country"], g["logs"], g["sources"], g["allowed"]]
           for g in geo["inbound"]]
          + [["Outbound let through", countries.name(g["country"]), g["country"], g["logs"], g["users"], g["high"]]
             for g in geo["outbound_allowed"]]
          + [["Other", o["label"], o["code"], o["logs"], "", ""] for o in geo["other"]], [22, 26, 8, 10, 16, 22])
    sheet("Guide", "How cases and priorities are made, and what the terms mean.", ["Term", "Meaning"],
          [*METHODOLOGY, *GLOSSARY], [26, 110])
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()
