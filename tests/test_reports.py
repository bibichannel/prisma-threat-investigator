"""Monthly customer report: a draft the analyst edits, exported as Word (.docx) and Excel (English)."""
import io

from openpyxl import load_workbook
from docx import Document

from conftest import upload, wait_for_enrichment
from fakelog import high_allowed, in_month, malware_dns, parked_noise, proxy_noise, to_csv


def setup(client):
    upload(client, to_csv(malware_dns() + high_allowed() + proxy_noise(n=60) + parked_noise()))
    wait_for_enrichment(client)
    return {c["entity"]: c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}


def draft(client, month="2026-11"):
    r = client.post("/api/reports", json={"tenant": "tenant-a", "month": month})
    assert r.status_code == 201, r.text
    return r.json()


DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


def word(client, rid, **params):
    r = client.get(f"/api/reports/{rid}/docx", params=params)
    assert r.status_code == 200 and r.headers["content-type"] == DOCX, r.text
    assert 'filename="threat-report-' in r.headers["content-disposition"] and ".docx" in r.headers["content-disposition"]
    return Document(io.BytesIO(r.content))


def text_of(doc) -> str:
    parts = [p.text for p in doc.paragraphs]
    parts += [cell.text for t in doc.tables for row in t.rows for cell in row.cells]
    return "\n".join(parts)


def test_new_draft_preselects_p1_and_p2_cases_and_all_gaps(client):
    ids = setup(client)
    d = draft(client)
    assert (d["tenant"], d["date_from"], d["date_to"]) == ("tenant-a", "2026-11-01", "2026-11-30")
    assert d["case_ids"] == [ids["corp\\bob"], ids["corp\\dave"], ids["corp\\carol"]]   # P1 then P2, by score
    assert set(d["gap_ids"]) == {"G1", "G2"}
    assert d["title"] == "Threat investigation report: tenant-a, November 2026"
    assert any("2 High/Critical" in p for p in d["key_points"])
    assert d["narrative"] == ""


def test_false_positives_are_not_preselected(client):
    ids = setup(client)
    dave = ids["corp\\dave"]
    client.post(f"/api/cases/{dave}/status", json={"status": "false_positive"})
    assert draft(client)["case_ids"] == [ids["corp\\bob"], ids["corp\\carol"]]


def test_benign_cases_are_not_preselected(client):
    ids = setup(client)
    dave = ids["corp\\dave"]
    client.post(f"/api/cases/{dave}/status", json={"status": "benign"})
    assert draft(client)["case_ids"] == [ids["corp\\bob"], ids["corp\\carol"]]


def test_draft_edits_are_kept(client):
    ids = setup(client)
    d = draft(client)
    r = client.put(f"/api/reports/{d['id']}", json={
        "case_ids": [ids["corp\\dave"]], "gap_ids": ["G1"], "key_points": ["One host ran an exploit kit."],
        "narrative": "We reviewed every P1 case with the customer's IT team.", "title": "November review"})
    assert r.status_code == 200, r.text
    again = client.get(f"/api/reports/{d['id']}").json()
    assert again["case_ids"] == [ids["corp\\dave"]] and again["gap_ids"] == ["G1"]
    assert again["key_points"] == ["One host ran an exploit kit."] and again["title"] == "November review"
    assert [x["id"] for x in client.get("/api/reports", params={"tenant": "tenant-a"}).json()] == [d["id"]]


def test_word_report_has_the_sections_of_a_monthly_threat_report(client):
    ids = setup(client)
    d = draft(client)
    client.put(f"/api/reports/{d['id']}", json={"case_ids": [ids["corp\\dave"]], "gap_ids": ["G1"],
                                                "narrative": "Reviewed with the IT team."})
    doc = word(client, d["id"])
    text = text_of(doc)
    headings = [p.text for p in doc.paragraphs if p.style.name == "Heading 1"]
    assert headings[:7] == ["1. Executive summary", "2. Threat landscape", "3. Notable incidents", "4. Exposure",
                            "5. Recommendations", "6. Follow-up on previous recommendations",
                            "Appendix A. Indicators of compromise"]
    assert {"Appendix B. Methodology", "Appendix C. Glossary"} <= set(headings)
    for needle in ("Threat investigation report: tenant-a, November 2026", "Reporting period", "Overall assessment",
                   "Top risks", "Priority actions", "Reviewed with the IT team.", "corp\\dave",
                   "What happened", "Impact", "Recommended actions", "Owner", "Month before", "High/Critical threats are only alerted", "Expected effect"):
        assert needle in text, needle
    assert ids["corp\\bob"] not in text                               # case not selected
    assert "Proxy/VPN avoidance is only sinkholed" not in text        # gap not selected


def test_word_report_has_charts(client):
    setup(client)
    doc = word(client, draft(client)["id"])
    images = [r for r in doc.part.rels.values() if "image" in r.reltype]
    assert len(images) >= 3                       # categories, severity x action, top users (one month: no trend)


def test_follow_up_shows_whether_last_months_gaps_are_still_seen(client):
    upload(client, to_csv(in_month(high_allowed() + proxy_noise(n=60), "2026-10") + proxy_noise(n=60)))
    text = text_of(word(client, draft(client)["id"]))
    assert "High/Critical threats are only alerted" in text and "No longer seen" in text
    assert "Proxy/VPN avoidance is only sinkholed" in text and "Still seen" in text


def test_pdf_export_is_gone(client):
    setup(client)
    assert client.get(f"/api/reports/{draft(client)['id']}/pdf").status_code == 404


def test_excel_sheets(client):
    ids = setup(client)
    d = draft(client)
    r = client.get(f"/api/reports/{d['id']}/xlsx")
    assert r.status_code == 200
    wb = load_workbook(io.BytesIO(r.content))
    assert wb.sheetnames == ["Actions", "Cases", "IOCs", "Policy changes", "Statistics", "Trend", "Locations", "Countries"]
    cases = list(wb["Cases"].values)
    assert cases[0][:4] == ("Case", "Priority", "User / host", "Threat")
    assert {row[2] for row in cases[1:]} == {"corp\\bob", "corp\\dave", "corp\\carol"}
    iocs = list(wb["IOCs"].values)
    assert "Verdict" in iocs[0] and any("evil-cdn.test" in row for row in iocs[1:])
    gaps = list(wb["Policy changes"].values)
    assert {row[0] for row in gaps[1:-1]} == {"G1", "G2"}   # the last row is the total
    assert "Recommendation" in gaps[0]


def test_unknown_report_and_bad_month(client):
    assert client.get("/api/reports/999").status_code == 404
    assert client.post("/api/reports", json={"tenant": "tenant-a", "month": "Nov"}).status_code == 422


def test_word_report_lists_what_is_rising(client):
    upload(client, to_csv(in_month(malware_dns(n=1), "2026-10") + malware_dns(n=3) + high_allowed()))
    text = text_of(word(client, draft(client)["id"]))
    assert "Rising this month" in text
    assert "T1059" in text and "New this month" in text
    assert "Inline Cloud Analyzed CMD Injection Traffic Detection" in text


def test_word_report_without_a_previous_month_says_so(client):
    setup(client)
    assert "compared with the month before once" in text_of(word(client, draft(client)["id"]))


def test_recommendations_show_the_expected_reduction(client):
    setup(client)
    d = draft(client)
    text = text_of(word(client, d["id"]))
    assert "Expected reduction" in text
    assert "2 fewer allowed events (2 High/Critical)" in text                       # G1
    assert "If the selected changes had been in place this month" in text
    assert "60 fewer threat events, 2 fewer allowed events (2 High/Critical), 2 cases fully covered" in text
    client.put(f"/api/reports/{d['id']}", json={"gap_ids": ["G1"]})
    text = text_of(word(client, d["id"]))
    assert "2 fewer allowed events (2 High/Critical), 1 case fully covered" in text   # total of G1 alone


def test_excel_policy_changes_have_the_expected_reduction(client):
    setup(client)
    r = client.get(f"/api/reports/{draft(client)['id']}/xlsx")
    rows = list(load_workbook(io.BytesIO(r.content))["Policy changes"].values)
    header = list(rows[0])
    for col in ("Fewer threat events", "Fewer allowed events", "Fewer High/Critical allowed", "Cases fully covered"):
        assert col in header, col
    g2 = next(row for row in rows[1:] if row[0] == "G2")
    assert g2[header.index("Fewer threat events")] == 60
    assert rows[-1][0] == "All selected (each log once)"
    assert rows[-1][header.index("Fewer allowed events")] == 2


def test_a_case_spanning_months_is_reported_with_the_figures_of_the_report_month(client):
    from dataclasses import replace
    october = [replace(e, action="alert") for e in in_month(malware_dns(n=5), "2026-10")]
    upload(client, to_csv(october + malware_dns(n=2, day=4)))           # 5 allowed in October, 2 sinkholed in November
    d = draft(client)
    text = text_of(word(client, d["id"]))
    assert "produced 2 dns-malware events on 1 day(s) in November 2026 (2026-11-04 10:00 to 2026-11-04 10:01)" in text
    assert "Firewall action: sinkhole." in text
    assert "The firewall sinkholed the DNS queries" in text              # October's allowed logs don't count
    assert "First seen 2026-10-04; 7 events since then." in text
    assert "(priority set over the whole case since 2026-10-04)" in text  # October's allowed logs made it P1
    r = client.get(f"/api/reports/{d['id']}/xlsx")
    ws = load_workbook(io.BytesIO(r.content))["Cases"]
    row = {h.value: c.value for h, c in zip(ws[1], ws[2])}
    assert (row["Logs"], row["First seen"], row["Action"], row["First seen (ever)"], row["Logs (ever)"]) == (
        2, "2026-11-04 10:00", "sinkhole", "2026-10-04 10:00", 7)
