"""Anonymised exports for sharing outside the team: no user names, internal addresses, rule or tenant names."""
import csv
import io

from openpyxl import load_workbook
from docx import Document

from conftest import upload, wait_for_enrichment
from fakelog import high_allowed, malware_dns, proxy_noise, to_csv

SECRETS = ("corp\\", "bob", "dave", "carol", "10.1.0.", "tenant-a", "Internet Access Rule", "intrazone-default")


def word_text(content: bytes) -> str:
    doc = Document(io.BytesIO(content))
    parts = [p.text for p in doc.paragraphs] + [c.text for t in doc.tables for row in t.rows for c in row.cells]
    parts += [p.text for s in doc.sections for p in (*s.header.paragraphs, *s.footer.paragraphs)]
    return "\n".join(parts)


def setup(client):
    upload(client, to_csv(malware_dns() + high_allowed() + proxy_noise(n=60)))
    wait_for_enrichment(client)
    return client.post("/api/reports", json={"tenant": "tenant-a", "month": "2026-11"}).json()["id"]


def test_anonymised_word_report_hides_people_internal_addresses_and_names(client):
    rid = setup(client)
    r = client.get(f"/api/reports/{rid}/docx", params={"anonymize": True})
    assert r.status_code == 200 and "anonymised" in r.headers["content-disposition"]
    text = word_text(r.content)
    for s in SECRETS:
        assert s not in text, s
    assert "user-" in text and "rule-" in text
    assert "198.51.100.7" in text and "evil-cdn.test" in text      # public indicators stay


def test_anonymised_excel_and_stable_pseudonyms(client):
    rid = setup(client)

    def cells():
        r = client.get(f"/api/reports/{rid}/xlsx", params={"anonymize": True})
        wb = load_workbook(io.BytesIO(r.content))
        return [str(v) for ws in wb for row in ws.values for v in row if v is not None]

    first = cells()
    assert not [c for c in first if any(s in c for s in SECRETS)]
    assert first == cells()                                         # same pseudonym every time


def test_plain_export_keeps_real_names(client):
    rid = setup(client)
    r = client.get(f"/api/reports/{rid}/xlsx")
    wb = load_workbook(io.BytesIO(r.content))
    assert any("corp\\dave" == row[2] for row in wb["Cases"].values)


def test_anonymised_raw_log_export(client):
    setup(client)
    r = client.get("/api/export/logs.csv", params={"tenant": "tenant-a", "date_from": "2026-11-01",
                                                    "date_to": "2026-11-30", "anonymize": True})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert len(rows) == 65
    assert not [v for row in rows for v in row.values() if v and any(s in v for s in SECRETS)]
    dave = [row for row in rows if row["Destination Address"] == "198.51.100.7"]
    assert dave and dave[0]["Source User"].startswith("user-") and dave[0]["Source Address"].startswith("internal-")


def test_customer_public_ranges_are_anonymised_too(client):
    client.put("/api/settings/enrichment", json={"customer_networks": ["198.51.100.0/28"]})
    rid = setup(client)
    r = client.get(f"/api/reports/{rid}/xlsx", params={"anonymize": True})
    wb = load_workbook(io.BytesIO(r.content))
    assert not [v for ws in wb for row in ws.values for v in row if v and "198.51.100.7" in str(v)]


def test_names_written_by_hand_are_replaced_without_touching_public_indicators(client):
    rid = setup(client)
    client.put(f"/api/reports/{rid}", json={
        "title": "TENANT-A November", "key_points": ["Dave and BOB were notified.", "Indicator bobcat.test is public."],
        "narrative": "Host \\\\fs01\\share and fd00::1 were checked."})
    text = word_text(client.get(f"/api/reports/{rid}/docx", params={"anonymize": True}).content)
    for s in ("TENANT-A", "Dave", "BOB ", "fs01", "fd00::1"):
        assert s not in text, s
    assert "bobcat.test" in text
