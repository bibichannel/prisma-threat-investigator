"""Monthly customer report: a draft the analyst edits, exported as PDF and Excel (English)."""
import io

from openpyxl import load_workbook
from pypdf import PdfReader

from conftest import upload, wait_for_enrichment
from fakelog import high_allowed, malware_dns, parked_noise, proxy_noise, to_csv


def setup(client):
    upload(client, to_csv(malware_dns() + high_allowed() + proxy_noise(n=60) + parked_noise()))
    wait_for_enrichment(client)
    return {c["entity"]: c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}


def draft(client, month="2026-11"):
    r = client.post("/api/reports", json={"tenant": "tenant-a", "month": month})
    assert r.status_code == 201, r.text
    return r.json()


def pdf_text(client, rid):
    r = client.get(f"/api/reports/{rid}/pdf")
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    assert "attachment" in r.headers["content-disposition"]
    return " ".join(p.extract_text() for p in PdfReader(io.BytesIO(r.content)).pages)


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


def test_pdf_has_executive_page_and_appendix_with_only_selected_content(client):
    ids = setup(client)
    d = draft(client)
    client.put(f"/api/reports/{d['id']}", json={"case_ids": [ids["corp\\dave"]], "gap_ids": ["G1"],
                                                "narrative": "Reviewed with the IT team."})
    text = pdf_text(client, d["id"])
    for needle in ("Threat investigation report: tenant-a, November 2026", "Executive summary", "Key findings",
                   "Reviewed with the IT team.", "corp\\dave", "High/Critical threats are only alerted",
                   "Appendix", "Methodology", "MITRE"):
        assert needle in text, needle
    assert ids["corp\\bob"] not in text                               # case not selected
    assert "Proxy/VPN avoidance is only sinkholed" not in text        # gap not selected


def test_excel_sheets(client):
    ids = setup(client)
    d = draft(client)
    r = client.get(f"/api/reports/{d['id']}/xlsx")
    assert r.status_code == 200
    wb = load_workbook(io.BytesIO(r.content))
    assert wb.sheetnames == ["Cases", "IOCs", "Policy changes", "Statistics", "Trend", "Locations", "Countries"]
    cases = list(wb["Cases"].values)
    assert cases[0][:4] == ("Case", "Priority", "User / host", "Threat")
    assert {row[2] for row in cases[1:]} == {"corp\\bob", "corp\\dave", "corp\\carol"}
    iocs = list(wb["IOCs"].values)
    assert "Verdict" in iocs[0] and any("evil-cdn.test" in row for row in iocs[1:])
    gaps = list(wb["Policy changes"].values)
    assert {row[0] for row in gaps[1:]} == {"G1", "G2"}
    assert "Recommendation" in gaps[0]


def test_unknown_report_and_bad_month(client):
    assert client.get("/api/reports/999").status_code == 404
    assert client.post("/api/reports", json={"tenant": "tenant-a", "month": "Nov"}).status_code == 422
