"""Import and report timestamps are stored in UTC even when the machine's zone is not UTC (#95)."""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from conftest import upload
from fakelog import malware_dns, to_csv
from pti import db
from pti.app import create_app


@pytest.fixture
def non_utc_client(tmp_path, monkeypatch, http_factory, clock, sleeps):
    real_connect = db.duckdb.connect

    def connect_ny(*args, **kwargs):
        return real_connect(*args, config={"TimeZone": "America/New_York"}, **kwargs)

    monkeypatch.setattr(db.duckdb, "connect", connect_ny)
    app = create_app(db_path=tmp_path / "test.duckdb", http_factory=http_factory, clock=clock, sleep=sleeps.append)
    with TestClient(app) as c:
        yield c


def _parse(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def test_import_and_report_timestamps_are_utc_in_a_non_utc_zone(non_utc_client):
    client = non_utc_client
    before = datetime.now(timezone.utc) - timedelta(seconds=5)
    assert upload(client, to_csv(malware_dns(n=2))).status_code == 200
    report = client.post("/api/reports", json={"tenant": "tenant-a", "month": "2026-11"})
    assert report.status_code == 201
    after = datetime.now(timezone.utc) + timedelta(seconds=5)

    imported_at = _parse(client.get("/api/imports").json()[0]["imported_at"])
    created_at = _parse(report.json()["created_at"])
    assert before <= imported_at <= after
    assert before <= created_at <= after
