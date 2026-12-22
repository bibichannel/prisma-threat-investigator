"""Anonymised exports for sharing outside the team: no user names, internal addresses, rule or tenant names."""
import csv
import io
from contextlib import contextmanager

from fastapi.testclient import TestClient

from openpyxl import load_workbook
from docx import Document

from conftest import upload, wait_for_enrichment
from pti.app import create_app
from fakelog import Event, high_allowed, malware_dns, proxy_noise, to_csv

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
    ids = [c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()]
    client.post("/api/cases/status", json={"ids": ids, "status": "tp_resolved"})
    r = client.get(f"/api/reports/{rid}/docx", params={"anonymize": True})
    assert r.status_code == 200 and "anonymised" in r.headers["content-disposition"]
    text = word_text(r.content)
    for s in SECRETS:
        assert s not in text, s
    assert "rule-" in text
    assert "Block 198.51.100.7" in text                             # public indicators stay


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
    assert any("corp\\dave" in row for row in wb["Cases"].values)


def test_anonymised_raw_log_export(client):
    setup(client)
    r = client.get("/api/export/logs.csv", params={"tenant": "tenant-a", "date_from": "2026-11-01",
                                                    "date_to": "2026-11-30", "anonymize": True})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert len(rows) == 65
    assert not [v for row in rows for v in row.values() if v and any(s in v for s in SECRETS)]
    dave = [row for row in rows if row["Destination Address"] == "198.51.100.7"]
    assert dave and dave[0]["Source User"].startswith("user-") and dave[0]["Source Address"].startswith("net-")


def test_customer_public_ranges_are_anonymised_too(client):
    client.put("/api/settings/enrichment", json={"customer_networks": ["198.51.100.0/28"]})
    rid = setup(client)
    r = client.get(f"/api/reports/{rid}/xlsx", params={"anonymize": True})
    wb = load_workbook(io.BytesIO(r.content))
    assert not [v for ws in wb for row in ws.values for v in row if v and "198.51.100.7" in str(v)]


def test_names_written_by_hand_are_replaced_without_touching_public_indicators(client):
    rid = setup(client)
    client.put(f"/api/reports/{rid}", json={
        "title": "TENANT-A November",
        "narrative": "Dave and BOB were notified.\nIndicator bobcat.test is public.\n"
                     "Host \\\\fs01\\share and fd00::1 were checked."})
    text = word_text(client.get(f"/api/reports/{rid}/docx", params={"anonymize": True}).content)
    for s in ("TENANT-A", "Dave", "BOB ", "fs01", "fd00::1"):
        assert s not in text, s
    assert "bobcat.test" in text


# ---- pseudonymization secret (Settings) ----

SECRET_URL = "/api/settings/pseudonymization"


def test_a_secret_shorter_than_8_characters_is_refused(client):
    before = client.get(SECRET_URL).json()["secret"]
    r = client.put(SECRET_URL, json={"secret": "7-chars"})
    assert r.status_code == 422
    assert "at least 8 characters" in r.json()["detail"]
    assert client.get(SECRET_URL).json()["secret"] == before


def test_a_secret_of_8_characters_is_accepted(client):
    r = client.put(SECRET_URL, json={"secret": "8-chars!"})
    assert r.status_code == 200
    assert client.get(SECRET_URL).json()["secret"] == "8-chars!"


@contextmanager
def fresh_install(tmp_path, http_factory, clock, sleeps, name):
    """A second installation with its own database file."""
    app = create_app(db_path=tmp_path / f"{name}.duckdb", http_factory=http_factory, clock=clock, sleep=sleeps.append)
    with TestClient(app) as c:
        yield c


ALIASED = ("Source User", "Source Address", "Destination Address", "Rule")


def anonymised_logs(client) -> list[tuple]:
    """The aliased columns of the anonymised log export."""
    setup(client)
    r = client.get("/api/export/logs.csv", params={"tenant": "tenant-a", "date_from": "2026-11-01",
                                                    "date_to": "2026-11-30", "anonymize": True})
    return sorted(tuple(row[c] for c in ALIASED) for row in csv.DictReader(io.StringIO(r.text)))


def test_a_secret_set_by_hand_gives_the_same_aliases_on_another_installation(tmp_path, http_factory, clock, sleeps):
    shared = "correct horse battery staple"
    with fresh_install(tmp_path, http_factory, clock, sleeps, "first") as a:
        assert a.put(SECRET_URL, json={"secret": shared}).json() == {"secret": shared}
        first = anonymised_logs(a)
    with fresh_install(tmp_path, http_factory, clock, sleeps, "second") as b:
        b.put(SECRET_URL, json={"secret": shared})
        assert anonymised_logs(b) == first
    with fresh_install(tmp_path, http_factory, clock, sleeps, "third") as c:
        c.put(SECRET_URL, json={"secret": "another secret of enough length"})
        assert anonymised_logs(c) != first


def test_generate_new_replaces_the_secret_with_a_random_one(client):
    before = client.get(SECRET_URL).json()["secret"]
    r = client.post(f"{SECRET_URL}/generate")
    assert r.status_code == 200
    new = r.json()["secret"]
    assert new != before and len(new) >= 20
    assert client.get(SECRET_URL).json()["secret"] == new


def test_the_secret_appears_in_no_export_or_other_settings(client):
    known = "pseudonym-secret-for-tests"
    client.put(SECRET_URL, json={"secret": known})
    rid = setup(client)
    period = {"tenant": "tenant-a", "date_from": "2026-11-01", "date_to": "2026-11-30"}
    bodies = [client.get("/api/settings/enrichment").content, client.get(f"/api/reports/{rid}").content]
    for anonymize in (True, False):
        bodies.append(client.get("/api/export/logs.csv", params={**period, "anonymize": anonymize}).content)
        bodies.append(word_text(client.get(f"/api/reports/{rid}/docx", params={"anonymize": anonymize}).content).encode())
        wb = load_workbook(io.BytesIO(client.get(f"/api/reports/{rid}/xlsx", params={"anonymize": anonymize}).content))
        bodies.append(" ".join(str(v) for ws in wb for row in ws.values for v in row if v is not None).encode())
    assert all(b and known.encode() not in b for b in bodies)


def test_internal_ip_aliases_show_the_subnet_and_the_host_separately(client):
    sources = {  # internal source -> the public destination that identifies its row in the export
        "10.1.0.20": "198.51.100.1", "10.1.0.40": "198.51.100.2", "10.2.0.40": "198.51.100.3",
        "fd00::1": "198.51.100.4", "fd00::2": "198.51.100.5", "fd00:0:0:1::1": "198.51.100.6"}
    upload(client, to_csv([Event(time=f"2026-11-04 10:0{i}:00 UTC", src=src, dst=dst)
                           for i, (src, dst) in enumerate(sources.items())]))
    r = client.get("/api/export/logs.csv", params={"tenant": "tenant-a", "anonymize": True})
    alias = {row["Destination Address"]: row["Source Address"] for row in csv.DictReader(io.StringIO(r.text))}
    alias = {src: alias[dst] for src, dst in sources.items()}
    parts = {src: a.split(".") for src, a in alias.items()}
    assert all(len(p) == 2 and p[0].startswith("net-") and p[1].startswith("h-") for p in parts.values()), alias
    assert len(set(alias.values())) == len(alias)                                   # one alias per host
    assert parts["10.1.0.20"][0] == parts["10.1.0.40"][0] != parts["10.2.0.40"][0]  # same /24
    assert parts["fd00::1"][0] == parts["fd00::2"][0] != parts["fd00:0:0:1::1"][0]  # same /64
