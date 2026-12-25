"""Monthly customer report: a draft the analyst reviews, exported as a two-page Word overview (.docx) and an Excel
workbook with the detail (English)."""
import io
from dataclasses import replace

from openpyxl import load_workbook
from docx import Document

from conftest import upload, wait_for_enrichment
from fakelog import (at_location, high_allowed, in_month, inbound_blocked, malware_dns, parked_noise, proxy_noise,
                     to_csv)

DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


def setup(client):
    upload(client, to_csv(malware_dns() + high_allowed() + proxy_noise(n=60) + parked_noise()))
    wait_for_enrichment(client)
    return {c["entity"]: c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}


def draft(client, month="2026-11"):
    r = client.post("/api/reports", json={"tenant": "tenant-a", "month": month})
    assert r.status_code == 201, r.text
    return r.json()


def confirm(client, *ids, note=None):
    client.post("/api/cases/status", json={"ids": list(ids), "status": "tp_resolved", "note": note})


def findings(client, rid):
    return client.get(f"/api/reports/{rid}/findings").json()["findings"]


def word(client, rid, **params):
    r = client.get(f"/api/reports/{rid}/docx", params=params)
    assert r.status_code == 200 and r.headers["content-type"] == DOCX, r.text
    assert 'filename="threat-report-' in r.headers["content-disposition"] and ".docx" in r.headers["content-disposition"]
    return Document(io.BytesIO(r.content))


def text_of(doc) -> str:
    parts = [p.text for p in doc.paragraphs]
    parts += [cell.text for t in doc.tables for row in t.rows for cell in row.cells]
    return "\n".join(parts)


def workbook(client, rid, **params):
    r = client.get(f"/api/reports/{rid}/xlsx", params=params)
    assert r.status_code == 200, r.text
    return load_workbook(io.BytesIO(r.content))


def table(ws) -> list[dict]:
    """Rows of a sheet as dicts; the header is on row 4, under the title."""
    header, *rows = list(ws.iter_rows(min_row=4, values_only=True))
    return [dict(zip(header, r)) for r in rows]


# ---- draft -----------------------------------------------------------------------------------------

def test_new_draft_takes_every_gap_and_needs_no_case_picking(client):
    setup(client)
    d = draft(client)
    assert (d["tenant"], d["date_from"], d["date_to"]) == ("tenant-a", "2026-11-01", "2026-11-30")
    assert set(d["gap_ids"]) == {"G1", "G2"} and d["edits"] == {} and "case_ids" not in d
    assert d["title"] == "Monthly threat report: tenant-a, November 2026"
    assert d["narrative"] == ""


def test_draft_edits_are_kept(client):
    setup(client)
    d = draft(client)
    r = client.put(f"/api/reports/{d['id']}", json={
        "gap_ids": ["G1"], "narrative": "We reviewed every P1 case with the customer.", "title": "November review",
        "edits": {"placement": {"gap:G1": "excel"}}})
    assert r.status_code == 200, r.text
    again = client.get(f"/api/reports/{d['id']}").json()
    assert again["gap_ids"] == ["G1"] and again["title"] == "November review"
    assert again["edits"] == {"placement": {"gap:G1": "excel"}}
    assert [x["id"] for x in client.get("/api/reports", params={"tenant": "tenant-a"}).json()] == [d["id"]]


def test_a_draft_follows_verdicts_given_after_it_was_made(client):
    ids = setup(client)
    rid = draft(client)["id"]
    confirm(client, ids["corp\\bob"])
    client.post(f"/api/cases/{ids['corp\\carol']}/status", json={"status": "benign"})
    cases = [i for f in findings(client, rid) for i in f["case_ids"]]
    assert ids["corp\\bob"] in cases and ids["corp\\carol"] not in cases


def test_unknown_report_and_bad_month(client):
    assert client.get("/api/reports/999").status_code == 404
    assert client.post("/api/reports", json={"tenant": "tenant-a", "month": "Nov"}).status_code == 422


def test_pdf_export_is_gone(client):
    setup(client)
    assert client.get(f"/api/reports/{draft(client)['id']}/pdf").status_code == 404


# ---- Word --------------------------------------------------------------------------------------------

def test_word_report_is_an_overview_with_actions_and_findings(client):
    setup(client)
    d = draft(client)
    client.put(f"/api/reports/{d['id']}", json={"narrative": "Reviewed with the customer."})
    doc = word(client, d["id"])
    text = text_of(doc)
    assert [p.text for p in doc.paragraphs if p.style.name == "Heading 1"] == [
        "1. The month at a glance", "2. What we need from you", "3. What we found"]
    for needle in ("Monthly threat report: tenant-a, November 2026", "2 High or Critical events got through.",
                   "Reviewed with the customer.", "logs of 2026-11-01 to 2026-11-20", "Done when", "What it means",
                   "Change the security profiles from alert to reset-both", "Rules: Internet Access Rule."):
        assert needle in text, needle


def test_word_report_names_no_customer_team_and_no_internal_wording(client):
    ids = setup(client)
    confirm(client, *ids.values())
    text = text_of(word(client, draft(client)["id"]))
    for needle in ("Who", "Owner:", "Firewall team", "firewall team", "AI run", "the tool suggested", "Analyst"):
        assert needle not in text, needle


def test_word_names_a_user_only_when_the_customer_must_act_on_them(client):
    ids = setup(client)
    rid = draft(client)["id"]
    assert "corp\\" not in text_of(word(client, rid))
    bob = ids["corp\\bob"]
    confirm(client, bob)
    client.put(f"/api/cases/{bob}/followup", json={"type": "domain", "target": "evil-cdn.test", "action": "Clean host"})
    text = text_of(word(client, rid))
    assert "corp\\bob" in text and "corp\\dave" not in text


def test_findings_only_in_excel_get_one_line_in_word(client):
    ids = setup(client)
    confirm(client, ids["corp\\bob"])
    doc = word(client, draft(client)["id"])
    assert "Malicious domains" not in "\n".join(p.text for p in doc.paragraphs if p.style.name == "Heading 2")
    [line] = [p.text for p in doc.paragraphs if p.style.name == "List Bullet"]
    assert line.startswith("Malicious domains (F-03): 1 case, 3 lookups, all stopped. Closed")


def test_a_month_with_nothing_to_report(client):
    upload(client, to_csv(in_month(parked_noise(), "2026-10")))
    text = text_of(word(client, draft(client)["id"]))
    assert "no threat logs for this period" in text and "Nothing this month." in text
    assert workbook(client, draft(client)["id"]).sheetnames[0] == "Start here"


def test_word_compares_with_last_month_and_follows_up_its_gaps(client):
    upload(client, to_csv(in_month(high_allowed() + proxy_noise(n=60), "2026-10") + proxy_noise(n=60)
                          + malware_dns(n=3)))
    text = text_of(word(client, draft(client)["id"]))
    assert "High/Critical let through 2 → 0" in text
    assert "Rising: generic:evil-cdn.test (new, 3)" in text
    assert "Still seen: Proxy/VPN avoidance is only sinkholed at DNS." in text
    assert "No longer seen: High/Critical threats are only alerted, not blocked." in text


def test_word_without_a_previous_month_says_so(client):
    setup(client)
    text = text_of(word(client, draft(client)["id"]))
    assert text.count("first month with logs") == 1 and "Earlier actions" not in text


def test_a_block_that_is_not_in_effect_is_followed_up(client):
    upload(client, to_csv(in_month(high_allowed(), "2026-10")))
    ids = [c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()]
    confirm(client, *ids)
    upload(client, to_csv(high_allowed(n=3)))
    rid = draft(client)["id"]
    assert "Blocks not yet in effect: 198.51.100.7 (recommended 2026-10, 3 events let through since)" in text_of(
        word(client, rid))
    [row] = [r for r in table(workbook(client, rid)["Indicators"]) if r["Indicator"] == "198.51.100.7"]
    assert row["Follow-up"].startswith("Block") and "still let through (3 logs since)" in row["Follow-up"]


# ---- Excel ---------------------------------------------------------------------------------------------

def test_excel_sheets_in_reading_order(client):
    setup(client)
    wb = workbook(client, draft(client)["id"])
    assert wb.sheetnames == ["Start here", "Actions", "Findings", "Cases", "Indicators", "Evidence logs",
                             "Policy changes", "Statistics", "Trend", "Locations", "Countries", "Guide"]
    assert [r["Sheet"] for r in table(wb["Start here"])] == wb.sheetnames[1:]


def test_excel_has_every_case_with_its_finding(client):
    ids = setup(client)
    rid = draft(client)["id"]
    rows = table(workbook(client, rid)["Cases"])
    where = {i: f["id"] for f in findings(client, rid) for i in f["case_ids"]}
    assert {r["Case"]: r["Finding"] for r in rows} == where
    assert {r["User / host"] for r in rows} == {"corp\\bob", "corp\\dave", "corp\\carol"}
    assert ids["corp\\erin"] not in where                              # P3 noise is statistics only
    assert {r["Verdict"] for r in rows} == {"Under review"}


def test_actions_match_word_and_leave_room_for_the_customer(client):
    setup(client)
    rid = draft(client)["id"]
    ws = workbook(client, rid)["Actions"]
    rows = table(ws)
    assert list(rows[0]) == ["Action", "Priority", "What to do", "Done when", "Finding", "Owner", "Status", "Due date",
                             "Comment"]
    [actions] = [t for t in word(client, rid).tables if t.rows[0].cells[0].text == "Action"]
    assert [r["What to do"] for r in rows] == [r.cells[2].text for r in actions.rows[1:]]
    assert {r["Status"] for r in rows} == {"Not started"} and not any(r["Owner"] for r in rows)
    assert ws.data_validations.dataValidation[0].formula1 == '"Not started,In progress,Done,Will not do"'


def test_each_indicator_is_listed_once_with_everyone_who_met_it(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + malware_dns(user="corp\\zoe")))
    wait_for_enrichment(client)
    [row] = [r for r in table(workbook(client, draft(client)["id"])["Indicators"]) if r["Type"] == "domain"]
    assert (row["Indicator"], row["Logs"], row["Users / hosts"], row["Who"]) == (
        "evil-cdn.test", 6, 2, "corp\\bob and corp\\zoe")


def test_evidence_logs_are_linked_from_their_case(client):
    ids = setup(client)
    wb = workbook(client, draft(client)["id"])
    logs = table(wb["Evidence logs"])
    assert len([r for r in logs if r["Case"] == ids["corp\\dave"]]) == 2
    assert {r["URL / domain"] for r in logs if r["Case"] == ids["corp\\bob"]} == {"evil-cdn.test"}
    for row in wb["Cases"].iter_rows(min_row=5):
        target = row[-1].hyperlink.location or row[-1].hyperlink.target
        first = int(target.rsplit("!A", 1)[1])
        assert wb["Evidence logs"].cell(first, 2).value == row[1].value


def test_evidence_logs_are_capped_per_case_and_in_all(client, monkeypatch):
    from pti import reports
    setup(client)
    rid = draft(client)["id"]
    monkeypatch.setattr(reports, "LOGS_PER_CASE", 10)
    wb = workbook(client, rid)
    assert len(table(wb["Evidence logs"])) == 10 + 2 + 3                # carol's 60 cut to 10
    [carol] = [r for r in table(wb["Cases"]) if r["User / host"] == "corp\\carol"]
    assert carol["Logs"] == 60 and carol["Evidence"] == "Logs → (newest 10)"
    monkeypatch.setattr(reports, "LOGS_IN_FILE", 8)
    assert len(table(workbook(client, rid)["Evidence logs"])) <= 8


def test_log_values_never_become_formulas_or_break_the_file(client):
    evil = [replace(e, url='=HYPERLINK("http://198.51.100.9","x")\x01') for e in high_allowed()]
    upload(client, to_csv(evil))
    rid = draft(client)["id"]
    wb = workbook(client, rid)
    cells = [c for ws in wb for row in ws.iter_rows() for c in row if str(c.value).startswith("=HYPERLINK")]
    assert cells and all(c.data_type == "s" for c in cells)
    word(client, rid)


def test_excel_policy_changes_have_the_expected_reduction(client):
    setup(client)
    rows = table(workbook(client, draft(client)["id"])["Policy changes"])
    assert [r["Gap"] for r in rows[:-1]] == ["G1", "G2"]
    assert rows[0]["Action"] == "A-01" and rows[0]["Fewer High/Critical allowed"] == 2
    assert rows[1]["Fewer threat events"] == 60
    assert rows[-1]["Gap"] == "All of them (each log once)" and rows[-1]["Fewer allowed events"] == 2


def test_policy_changes_are_ordered_by_what_they_stop(client):
    inbound = [replace(e, action="alert", severity="Medium") for e in inbound_blocked(n=4)]
    one = [replace(e, action="alert") for e in malware_dns(user="corp\\zed", n=1)]
    upload(client, to_csv(at_location(malware_dns() + inbound, "Region A") + at_location(one, "Region B")))
    rows = table(workbook(client, draft(client)["id"])["Policy changes"])
    assert [r["Gap"] for r in rows[:-1]] == ["G3", "G6", "G7"]          # 4 events before 1, whatever the severity


def test_a_case_spanning_months_is_reported_with_the_figures_of_the_report_month(client):
    october = [replace(e, action="alert") for e in in_month(malware_dns(n=5), "2026-10")]
    upload(client, to_csv(october + malware_dns(n=2, day=4)))           # 5 allowed in October, 2 sinkholed in November
    rid = draft(client)["id"]
    [row] = table(workbook(client, rid)["Cases"])
    assert (row["Logs"], row["First seen"], row["Outcome"], row["First seen (ever)"], row["Logs (ever)"]) == (
        2, "2026-11-04 10:00", "Stopped at DNS (sinkhole)", "2026-10-04 10:00", 7)
    assert "2 lookups, all stopped" in text_of(word(client, rid))


# ---- High/Critical threats that were stopped (#85) ---------------------------------------------------

def test_word_says_how_many_high_and_critical_events_were_stopped(client):
    upload(client, to_csv([replace(inbound_blocked()[0], severity="Critical")]))
    wait_for_enrichment(client)
    rid = draft(client)["id"]
    text = text_of(word(client, rid))
    assert "The one High or Critical event was stopped." in text
    assert "High/Critical events let through (1 stopped)" in text
    assert "Attacks from the internet were stopped (F-01): 1 case, 1 event (High/Critical), stopped." in text
    [row] = table(workbook(client, rid)["Cases"])
    assert (row["Priority"], row["Severity"], row["Verdict"]) == ("P3", "Critical", "Stopped, no review needed")


def test_word_gives_let_through_and_stopped_together(client):
    upload(client, to_csv(high_allowed() + [replace(high_allowed()[0], action="reset-both", session="1")]))
    wait_for_enrichment(client)
    assert "2 High or Critical events got through; 1 was stopped." in text_of(word(client, draft(client)["id"]))


def test_word_says_there_were_none_only_when_none_was_seen(client):
    upload(client, to_csv(parked_noise()))
    wait_for_enrichment(client)
    text = text_of(word(client, draft(client)["id"]))
    assert "No High or Critical threat was seen." in text and "stopped)" not in text


# ---- figures of page 1 --------------------------------------------------------------------------------

def test_invalid_requests_to_the_proxy_are_not_counted_as_dns(client):
    """The firewall logs them as dns-benign, High, although no domain was looked up."""
    broken = [replace(e, category="dns-benign", threat="HTTP.Host header missing, ", severity="High", action="deny",
                      subtype="vulnerability", app="unknown", to_zone="proxy") for e in inbound_blocked()]
    events = broken + parked_noise()
    upload(client, to_csv(events))
    wait_for_enrichment(client)
    rows = list(workbook(client, draft(client)["id"])["Statistics"].iter_rows(values_only=True))
    start = next(i for i, r in enumerate(rows) if r[0] == "Kind")
    kinds = {}
    for r in rows[start + 1:]:
        if not r[0]:
            break
        kinds[r[0]] = r[1] + r[2]
    assert kinds == {"Invalid requests to the proxy": len(broken),
                     "Low-value DNS (parked, new, ads)": len(parked_noise())}


def test_the_overview_counts_every_finding_under_review(client):
    setup(client)
    rid = draft(client)["id"]
    waiting = sum(f["state"] == "review" for f in findings(client, rid))
    assert waiting and any(f["placement"] == "excel" for f in findings(client, rid) if f["state"] == "review")
    assert f"We are still reviewing {('one finding', 'two findings', 'three findings')[waiting - 1]}." in text_of(
        word(client, rid))


def test_page_one_shows_events_and_cases_by_severity(client):
    setup(client)
    doc = word(client, draft(client)["id"])
    [t] = [t for t in doc.tables if t.rows[0].cells[0].text == "Severity"]
    header, *rows = [[c.text for c in r.cells] for r in t.rows]
    assert header == ["Severity", "Events", "Let through", "Cases", "P1/P2 cases", "Main type"]
    assert [r[0] for r in rows] == ["Critical", "High", "Medium", "Low", "Informational", "Total"]
    by = {r[0]: r for r in rows}
    cases = client.get("/api/cases", params={"tenant": "tenant-a"}).json()
    assert by["High"][2] == str(len(high_allowed()))
    for i in (1, 2, 3, 4):
        assert int(by["Total"][i]) == sum(int(r[i]) for r in rows[:-1])
    assert int(by["Total"][1]) == sum(c["log_count"] for c in cases) and int(by["Total"][3]) == len(cases)
    assert int(by["Total"][4]) == sum(c["tier"] != "P3" for c in cases)
    assert "Let through: the firewall logged the threat but did not block it (action alert or allow)." in text_of(doc)


def test_a_case_counts_once_under_its_most_severe_event(client):
    events = parked_noise(n=3)
    upload(client, to_csv([replace(events[0], severity="Critical"), *events[1:]]))
    wait_for_enrichment(client)
    [t] = [t for t in word(client, draft(client)["id"]).tables if t.rows[0].cells[0].text == "Severity"]
    cases = {r.cells[0].text: r.cells[3].text for r in t.rows}
    assert (cases["Critical"], cases["Low"], cases["Total"]) == ("1", "0", "1")


# ---- wording a customer reads --------------------------------------------------------------------------

def test_the_overview_explains_what_most_high_events_are(client):
    broken = [replace(e, category="dns-benign", threat="HTTP.Host header missing, ", severity="High", action="deny",
                      to_zone="proxy") for e in inbound_blocked(n=9) + inbound_blocked(n=9)]
    broken = [replace(e, session=str(i)) for i, e in enumerate(broken)]
    upload(client, to_csv(broken + parked_noise()))
    wait_for_enrichment(client)
    text = text_of(word(client, draft(client)["id"]))
    assert "All 18 High or Critical events were stopped." in text
    assert "Of the 18 High and Critical events, 18 were invalid requests to the proxy." in text


def test_a_month_that_is_not_over_is_called_partial(client):
    setup(client)
    assert "logs of 2026-11-01 to 2026-11-20 (partial month)" in text_of(word(client, draft(client)["id"]))


def test_a_domain_action_says_where_the_users_are_listed(client):
    upload(client, to_csv(malware_dns() + malware_dns(user="corp\\carol")))
    wait_for_enrichment(client)
    confirm(client, *[c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()])
    assert "The users are listed in Excel, sheet Cases." in text_of(word(client, draft(client)["id"]))


def test_a_policy_finding_with_every_case_open_says_review_in_progress(client):
    setup(client)
    text = text_of(word(client, draft(client)["id"]))
    assert "case review in progress" in text and "of 1 case" not in text


def test_the_file_properties_do_not_name_the_library(client):
    setup(client)
    rid = draft(client)["id"]
    props = word(client, rid).core_properties
    assert (props.author, props.comments) == ("", "") and props.title.startswith("Monthly threat report")
    assert props.created.year >= 2026
    assert workbook(client, rid).properties.creator != "openpyxl"


def test_outbound_alerts_are_not_called_scanning(client):
    leaks = [replace(e, category="info-leak", severity="Informational") for e in high_allowed()]
    upload(client, to_csv(leaks))
    assert "2 were let through, mainly flagged outbound connections (2)." in text_of(word(client, draft(client)["id"]))


def test_the_workbook_reads_well_on_its_own(client):
    requests = [replace(e, threat=name, category="dns-benign", severity="High") for name in ("Header missing, ", "Bad host, ")
                for e in inbound_blocked()]
    upload(client, to_csv(malware_dns() + requests))
    confirm(client, *[c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()])
    wb = workbook(client, draft(client)["id"])
    texts = [c.value for ws in wb for row in ws.iter_rows() for c in row if isinstance(c.value, str)]
    assert not [t for t in texts if ", ," in t or t.endswith(",") or "Excel, sheet" in t]
    assert "Confirmed threat" in texts and "Header missing" in texts
    assert "Rising this month" not in texts          # nothing to compare with in the first month
