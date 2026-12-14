"""TLS verification for enrichment lookups, for networks where a proxy re-signs HTTPS with a corporate CA."""
import ssl
from pathlib import Path

import truststore
from fastapi.testclient import TestClient

from conftest import upload, wait_for_enrichment
from fakelog import malware_dns, to_csv
from pti.app import create_app

TEST_CA = Path(__file__).parent / "certs" / "test-ca.pem"


def tls(client):
    return client.get("/api/settings/enrichment").json()["tls"]


def set_keys(client, **keys):
    assert client.put("/api/settings/enrichment", json={"keys": keys}).status_code == 200


def put_tls(client, **body):
    return client.put("/api/settings/enrichment", json={"tls": body})


def test_lookups_verify_against_the_system_trust_store_by_default(client, tls_clients):
    assert tls(client) == {"mode": "system", "ca_bundle": None, "from_env": False, "warning": None, "error": None}
    assert isinstance(tls_clients[-1], truststore.SSLContext)


def test_a_custom_ca_bundle_rebuilds_the_client_without_a_restart(client, tls_clients):
    r = put_tls(client, mode="ca_bundle", ca_bundle=str(TEST_CA))
    assert r.status_code == 200, r.text
    assert r.json()["tls"]["mode"] == "ca_bundle" and r.json()["tls"]["ca_bundle"] == str(TEST_CA)
    assert len(tls_clients) == 2
    ctx = tls_clients[-1]
    assert isinstance(ctx, ssl.SSLContext) and not isinstance(ctx, truststore.SSLContext)
    assert any("PTI Test CA" in str(c["subject"]) for c in ctx.get_ca_certs())


def test_a_missing_or_non_pem_ca_bundle_is_rejected(client, tls_clients, tmp_path):
    r = put_tls(client, mode="ca_bundle", ca_bundle=str(tmp_path / "missing.pem"))
    assert r.status_code == 422 and "not found" in r.json()["detail"]
    junk = tmp_path / "junk.pem"
    junk.write_text("hello")
    r = put_tls(client, mode="ca_bundle", ca_bundle=str(junk))
    assert r.status_code == 422 and "not a PEM" in r.json()["detail"]
    assert put_tls(client, mode="sometimes").status_code == 422
    assert tls(client)["mode"] == "system" and len(tls_clients) == 1


def test_verification_off_warns_in_settings_and_in_the_run_status(client, web, tls_clients):
    r = put_tls(client, mode="off")
    assert r.status_code == 200
    assert tls_clients[-1] is False
    assert "TLS verification is off" in r.json()["tls"]["warning"]
    upload(client, to_csv(malware_dns()))
    status = wait_for_enrichment(client)
    assert status["verified"] is False
    assert "TLS verification is off" in status["tls_warning"]
    assert [run["tenant"] for run in status["unverified_runs"]] == ["tenant-a"]

    put_tls(client, mode="system")
    client.post("/api/enrich/run", json={"tenant": "tenant-a"})
    status = wait_for_enrichment(client)
    assert status["verified"] is True and status["tls_warning"] is None
    assert len(status["unverified_runs"]) == 1  # the history of unverified runs stays


def test_environment_variable_wins_over_the_setting(client, tls_clients, monkeypatch):
    monkeypatch.setenv("PTI_CA_BUNDLE", str(TEST_CA))
    r = put_tls(client, mode="off")
    assert r.status_code == 200
    assert r.json()["tls"] == {"mode": "ca_bundle", "ca_bundle": str(TEST_CA), "from_env": True,
                               "warning": None, "error": None}
    assert isinstance(tls_clients[-1], ssl.SSLContext)


def test_an_unusable_ca_bundle_from_the_environment_falls_back_to_the_system_store(tmp_path, http_factory,
                                                                                   tls_clients, monkeypatch):
    monkeypatch.setenv("PTI_CA_BUNDLE", str(tmp_path / "gone.pem"))
    with TestClient(create_app(db_path=tmp_path / "t.duckdb", http_factory=http_factory)) as c:
        assert "not found" in tls(c)["error"]
    assert isinstance(tls_clients[-1], truststore.SSLContext)


def test_a_certificate_failure_names_the_setting_to_change(client, web):
    set_keys(client, virustotal="k")
    client.put("/api/settings/enrichment", json={"auto_enrich": False})
    upload(client, to_csv(malware_dns()))
    web.tls_error = ("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
                     "unable to get local issuer certificate (_ssl.c:1000)")
    cid = client.get("/api/cases", params={"tenant": "tenant-a"}).json()[0]["id"]
    iocs = client.post(f"/api/cases/{cid}/enrich").json()["iocs"]
    errors = [s["error"] for i in iocs if i["enrichment"] for s in i["enrichment"]["sources"]]
    assert errors and all("TLS verification" in e and "CERTIFICATE_VERIFY_FAILED" not in e for e in errors)
