from conftest import upload
from fakelog import COLUMNS, Event, malware_dns, parked_noise, to_csv, to_xlsx


def test_import_csv_reports_row_count(client):
    res = upload(client, to_csv(parked_noise(n=5)))
    assert res.status_code == 200
    body = res.json()
    assert body["tenant"] == "tenant-a"
    assert body["rows"] == 5
    assert body["duplicates"] == 0


def test_import_xlsx_export(client):
    res = upload(client, to_xlsx(malware_dns(n=3) + parked_noise(n=2)), filename="export.xlsx")
    assert res.status_code == 200
    assert res.json()["rows"] == 5


def test_reimporting_same_file_adds_no_duplicate_logs(client):
    content = to_csv(malware_dns(n=3))
    upload(client, content)
    again = upload(client, content).json()
    assert again["rows"] == 0
    assert again["duplicates"] == 3


def test_same_logs_in_another_tenant_are_not_duplicates(client):
    content = to_csv(malware_dns(n=3))
    upload(client, content, tenant="tenant-a")
    assert upload(client, content, tenant="tenant-b").json()["rows"] == 3


def test_file_without_required_columns_is_rejected(client):
    cols = [c for c in COLUMNS if c != "Threat Category"]
    res = upload(client, to_csv(parked_noise(n=2), columns=cols))
    assert res.status_code == 422
    assert "Threat Category" in res.json()["detail"]


def test_missing_optional_columns_are_reported(client):
    cols = [c for c in COLUMNS if c not in ("Packet", "HTTP Method")]
    body = upload(client, to_csv(parked_noise(n=2), columns=cols)).json()
    assert body["rows"] == 2
    assert set(body["missing_columns"]) == {"Packet", "HTTP Method"}


def test_imports_are_listed_with_period(client):
    upload(client, to_csv(malware_dns(n=2, day=4) + parked_noise(n=1)), tenant="tenant-a")
    listed = client.get("/api/imports").json()
    assert len(listed) == 1
    assert listed[0]["tenant"] == "tenant-a"
    assert listed[0]["rows"] == 3
    assert listed[0]["first_ts"].startswith("2026-11-04")
    assert listed[0]["last_ts"].startswith("2026-11-07")
