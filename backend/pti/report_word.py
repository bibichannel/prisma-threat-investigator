"""The Word report: two pages for the customer's lead. Page 1 says how the month went and what the customer has to do;
page 2 explains the findings behind it. Everything else is in the workbook (report_excel.py)."""
from __future__ import annotations

import io
from datetime import datetime, timezone

from .findings import STATES, listed, plural
from .reports import clean, period_label

NAVY = "1F3A5F"
TILES = ("E6F2EA", "FBE9E7", "FFF4DC", "E9EEF5")
RISING = 2


def headline(c: dict) -> str:
    """The one sentence a lead reads first."""
    k = c["stats"]["kpis"]
    through, stopped = k["high_allowed"], k["high_blocked"]
    if through:
        rest = f"; {stopped:,} {'was' if stopped == 1 else 'were'} stopped" if stopped else ""
        return f"{plural(through, 'High or Critical event')} got through{rest}."
    if stopped:
        return ("The one High or Critical event was stopped." if stopped == 1
                else f"All {stopped:,} High or Critical events were stopped.")
    return "No High or Critical threat was seen."


def overview(c: dict) -> str:
    k = c["stats"]["kpis"]
    if not k["logs"]:
        return "There are no threat logs for this period."
    through = sum(x["allowed"] for x in c["kinds"])
    text = f"Prisma Access stopped {_share(k['logs'] - through, k['logs'])} of the {plural(k['logs'], 'threat event')}."
    if through:
        top = [x for x in sorted(c["kinds"], key=lambda x: -x["allowed"]) if x["allowed"]][:2]
        if 2 * top[0]["allowed"] > through:
            top = top[:1]
        text += (f" {through:,} {'was' if through == 1 else 'were'} let through, mainly "
                 + listed([f"{_lower(x['kind'])} ({x['allowed']:,})" for x in top]) + ".")
    text += _noise(c)
    in_word = [f for f in c["findings"] if f["placement"] == "word"]
    need = [f for f in in_word if f["state"] == "action"]
    if need:
        text += f" {_few(len(need), 'finding needs', 'findings need')} your action this month."
    policy = _policy_actions(c)
    if policy:
        text += f" {_few(len(policy), 'policy change', 'policy changes')} would close the main gaps."
    review = [f for f in c["findings"] if f["state"] == "review"]  # also those with one line under "Also seen"
    if review:
        text += f" We are still reviewing {_few(len(review), 'finding', 'findings').lower()}."
    return text


TERMS = ("Let through: the firewall logged the threat but did not block it (action alert or allow). Stopped: any other "
         "action, such as drop, reset or sinkhole. Severity is the firewall's rating of one event, and a case counts "
         "under its most severe one. P1 cases need action first, P2 cases need a review.")


def severity_rows(c: dict) -> list[list[str]]:
    """The severity table of page 1, with a total row."""
    counts = ("logs", "allowed", "cases", "review")
    rows = [[s["severity"], *(f"{s[k]:,}" for k in counts), f"{s['main'][0]} ({s['main'][1]:,})" if s["main"] else ""]
            for s in c["severities"]]
    return [*rows, ["Total", *(f"{sum(s[k] for s in c['severities']):,}" for k in counts), ""]]


def _lower(kind: str) -> str:
    if kind == "Other":
        return "events of other kinds"
    return kind if kind[1:2].isupper() else kind[:1].lower() + kind[1:]


def _noise(c: dict) -> str:
    """What most High and Critical events are, when one kind makes up nearly all of them."""
    k = c["stats"]["kpis"]
    total = k["high_allowed"] + k["high_blocked"]
    mains = [s["main"] for s in c["severities"] if s["severity"] in ("Critical", "High") and s["main"]]
    kind, n = max(mains, key=lambda m: m[1], default=("", 0))
    return f" Of the {total:,} High and Critical events, {n:,} were {_lower(kind)}." if total >= 10 and 10 * n >= 9 * total else ""


def _few(n: int, one: str, many: str) -> str:
    words = ("No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine")
    return f"{words[n] if n < len(words) else n} {one if n == 1 else many}"


def _share(part: int, whole: int) -> str:
    """Rounded down below 100%, so "100%" always means everything."""
    return f"{100 * part // whole}%"


def _actions(c: dict) -> list[dict]:
    return sorted((a for f in c["findings"] for a in f["actions"]), key=lambda a: a["id"])


def _policy_actions(c: dict) -> list[dict]:
    return [a for a in _actions(c) if a["gaps"]]


def compared(c: dict) -> str:
    """This month against the month before, and what is rising."""
    b, k = c["before"], c["stats"]["kpis"]
    if not b:
        return "this is the first month with logs, so the comparison starts next month."
    parts = [f"{name} {old:,} → {new:,}" for name, old, new in (
        ("threat events", b["logs"], k["logs"]), ("High/Critical let through", b["high_allowed"], k["high_allowed"]),
        ("P1 cases", b["cases"]["P1"], k["cases"]["P1"]))]
    up = [t for t in c["rising"]["threats"] if t["change"] > 0][:RISING]
    rising = f" Rising: {listed([_rise(t) for t in up])}." if up else ""
    return ", ".join(parts) + "." + rising


def _rise(t: dict) -> str:
    return f"{t['threat']} (new, {t['logs']:,})" if t["new"] else f"{t['threat']} (+{t['change']:,})"


def earlier(c: dict) -> str:
    """What became of last month's policy changes and of the blocks recommended before."""
    prev = c["previous_gaps"]
    now = {g["id"] for g in c["all_gaps"]}
    parts = []
    if prev is None:
        pass  # the first month: page 1 has just said so
    elif not prev:
        parts.append("no policy change was open from the month before.")
    else:
        still, gone = [g for g in prev if g["id"] in now], [g for g in prev if g["id"] not in now]
        if still:
            parts.append(f"Still seen: {'; '.join(g['title'] for g in still)}.")
        if gone:
            parts.append(f"No longer seen: {'; '.join(g['title'] for g in gone)}.")
    late = [(i["value"], r["still_allowed"]) for i in c["indicators"] for r in i["rows"] if r["still_allowed"]]
    if late:
        parts.append("Blocks not yet in effect: " + listed(dict.fromkeys(
            f"{v} (recommended {s['since']}, {s['logs']:,} events let through since)" for v, s in late), "Indicators") + ".")
    text = " ".join(parts)
    return text[:1].upper() + text[1:]


def scope(f: dict) -> str:
    parts = [f["priority"]]
    if f["users"]:
        parts.append(plural(f["users"], "user or device", "users or devices") if f["kind"] != "domain"
                     else plural(f["users"], "user"))
    if f["targets"]:
        parts.append(plural(f["targets"], "target address", "target addresses"))
    if f["case_ids"]:
        parts.append(plural(len(f["case_ids"]), "case"))
    parts.append(plural(f["logs"], f["unit"]) + (f", {f['allowed']:,} let through" if f["allowed"] else ""))
    return " · ".join([*parts, state(f)])


def state(f: dict) -> str:
    refs = f" ({', '.join(a['id'] for a in f['actions'])})" if f["actions"] else ""
    partly = ("" if not f["open_cases"] or f["state"] == "review" else "; case review in progress"
              if f["open_cases"] == len(f["case_ids"]) else
              f"; {f['open_cases']} of {plural(len(f['case_ids']), 'case')} still under review")
    return STATES[f["state"]] + refs + partly


def _line(f: dict) -> str:
    """A finding that is only in the workbook, as one line."""
    how = f"{f['allowed']:,} let through" if f["allowed"] else "all stopped" if f["logs"] > 1 else "stopped"
    high = "" if not f["high"] else " (High/Critical)" if f["high"] == f["logs"] else f" ({f['high']:,} High/Critical)"
    count = f"{plural(len(f['case_ids']), 'case')}, " if f["case_ids"] else ""
    return f"{f['title']} ({f['id']}): {count}{plural(f['logs'], f['unit'])}{high}, {how}. {state(f)}."


def render(c: dict) -> bytes:
    from docx import Document
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt, RGBColor

    r, k = c["report"], c["stats"]["kpis"]
    navy = RGBColor.from_string(NAVY)
    doc = Document()
    sec = doc.sections[0]
    sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)
    sec.left_margin = sec.right_margin = Cm(2.0)
    sec.top_margin = sec.bottom_margin = Cm(1.7)
    normal = doc.styles["Normal"]
    normal.font.name, normal.font.size = "Calibri", Pt(10.5)
    normal.paragraph_format.space_after = Pt(5)
    for name, size in (("Heading 1", 14), ("Heading 2", 11.5)):
        style = doc.styles[name]
        style.font.name, style.font.size, style.font.color.rgb = "Calibri", Pt(size), navy
        style.paragraph_format.space_before, style.paragraph_format.space_after = Pt(11), Pt(4)

    def para(text="", lead=None, size=None, italic=False, keep=False):
        p = doc.add_paragraph()
        if lead:
            p.add_run(clean(lead)).bold = True
        p.add_run(clean(text)).italic = italic
        for run in p.runs if size else ():
            run.font.size = Pt(size)
        p.paragraph_format.keep_with_next = keep
        return p

    def gap(points=0):
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(points)
        p.paragraph_format.line_spacing = Pt(8)

    def write(cell, text, bold=False, size=9.5, color=None):
        p = cell.paragraphs[0]
        p.paragraph_format.space_after = Pt(2)
        run = p.add_run(clean(str(text)))
        run.bold, run.font.size = bold, Pt(size)
        if color:
            run.font.color.rgb = RGBColor.from_string(color)

    def shade(cell, color):
        el = OxmlElement("w:shd")
        el.set(qn("w:val"), "clear"); el.set(qn("w:fill"), color)
        cell._tc.get_or_add_tcPr().append(el)

    def row_flag(row, tag):
        row._tr.get_or_add_trPr().append(OxmlElement(tag))

    def table(header, rows, widths):
        t = doc.add_table(rows=1, cols=len(header))
        t.style, t.autofit, t.alignment = "Table Grid", False, WD_TABLE_ALIGNMENT.CENTER
        for cell, h in zip(t.rows[0].cells, header):
            write(cell, h, True, 9, "FFFFFF")
            shade(cell, NAVY)
        row_flag(t.rows[0], "w:tblHeader")  # repeated when the table runs onto the next page
        for values in rows:
            row = t.add_row()
            row_flag(row, "w:cantSplit")
            for i, (cell, v) in enumerate(zip(row.cells, values)):
                write(cell, v, bold=i == 0)
        for col, w in zip(t.columns, widths):
            col.width = Cm(w)
            for cell in col.cells:
                cell.width = Cm(w)
        gap()

    # -- 1. the month at a glance ---------------------------------------------------------------
    title = para()
    run = title.add_run(clean(r["title"]))
    run.bold, run.font.size, run.font.color.rgb = True, Pt(19), navy
    para(f"Prisma Access · {r.get('location') or 'all locations'} · {period_label(c)}", size=9, italic=True)
    doc.add_heading("1. The month at a glance", level=1)
    para(lead=headline(c))
    para(overview(c))
    for line in r["narrative"].split("\n"):
        if line.strip():
            para(line)
    actions = _actions(c)
    policy = _policy_actions(c)
    tiles = doc.add_table(rows=1, cols=4)
    tiles.alignment = WD_TABLE_ALIGNMENT.CENTER
    for cell, color, (value, text) in zip(tiles.rows[0].cells, TILES, [
            (f"{k['high_allowed']:,}", "High/Critical events let through"
             + (f" ({k['high_blocked']:,} stopped)" if k["high_blocked"] else "")),
            (sum(1 for a in actions if a["priority"] == "P1"), "urgent actions for you (P1)"),
            (len(policy), "policy changes recommended"),
            (f"{k['cases']['P1'] + k['cases']['P2']:,}",
             f"cases that needed review ({k['cases']['P1']:,} P1, {k['cases']['P2']:,} P2)")]):
        shade(cell, color)
        write(cell, value, True, 22, NAVY)
        p = cell.add_paragraph()
        p.paragraph_format.space_after = Pt(4)
        p.add_run(text).font.size = Pt(9)
    gap()
    if k["logs"]:
        doc.add_heading("Events and cases by severity", level=2)
        table(["Severity", "Events", "Let through", "Cases", "P1/P2 cases", "Main type"], severity_rows(c),
              [2.6, 1.9, 2.1, 1.6, 2.2, 6.6])
        para(TERMS, size=8.5, italic=True)
    para(compared(c), lead="Compared with last month: ", size=9)

    # -- 2. what we need from you -----------------------------------------------------------------
    doc.add_heading("2. What we need from you", level=1)
    if before := earlier(c):
        para(before, lead="Earlier actions: ")
    if actions:
        para("Owner, due date and progress are tracked in the Excel file, sheet Actions.")
        table(["Action", "Priority", "What to do", "Done when"],
              [[a["id"], a["priority"], a["text"], a["done"]] for a in actions], [1.5, 1.6, 8.6, 5.3])
    else:
        para("Nothing this month.")

    # -- 3. what we found ---------------------------------------------------------------------------
    doc.add_heading("3. What we found", level=1)
    para("Cases with the same cause are reported as one finding. The Excel file holds the cases, indicators and logs "
         "behind each finding, plus locations, countries, methodology and glossary.")
    for f in c["findings"]:
        if f["placement"] != "word":
            continue
        doc.add_heading(clean(f"{f['id']} · {f['title']}"), level=2)
        para(scope(f), size=9, italic=True, keep=True)
        para(f["what"], keep=True)
        para(f["meaning"], lead="What it means: ")
    rest = [f for f in c["findings"] if f["placement"] != "word"]
    if rest:
        doc.add_heading("Also seen", level=2)
        for f in rest:
            p = doc.add_paragraph(clean(_line(f)), style="List Bullet")
            p.paragraph_format.space_after = Pt(2)
    if not c["findings"]:
        para("No case needed review this month.")

    footer = sec.footer.paragraphs[0]
    footer.text = clean(f"{r['title']} · Confidential · Page ")
    for kind, text in (("begin", None), (None, "PAGE"), ("end", None)):
        run = footer.add_run()
        el = OxmlElement("w:fldChar" if kind else "w:instrText")
        if kind:
            el.set(qn("w:fldCharType"), kind)
        else:
            el.set(qn("xml:space"), "preserve"); el.text = text
        run._r.append(el)
    for run in footer.runs:
        run.font.size = Pt(8)
    # the library's template carries its own name and a date of 2013
    props = doc.core_properties
    props.title, props.author, props.comments, props.last_modified_by = clean(r["title"]), "", "", ""
    props.created = props.modified = datetime.now(timezone.utc).replace(tzinfo=None)
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()
