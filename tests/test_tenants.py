"""Tenants typed on import are remembered for the next import."""
from conftest import upload
from fakelog import COLUMNS, malware_dns, parked_noise, to_csv


def saved(client):
    return client.get("/api/tenants/saved").json()


def test_no_tenants_saved_at_start(client):
    assert saved(client) == []


def test_tenant_of_a_successful_import_is_saved(client):
    upload(client, to_csv(malware_dns()), tenant="tenant-b")
    upload(client, to_csv(parked_noise()), tenant="tenant-a")
    assert saved(client) == ["tenant-a", "tenant-b"]


def test_same_name_with_other_case_or_spaces_reuses_saved_tenant(client):
    upload(client, to_csv(malware_dns()), tenant="tenant-a")
    res = upload(client, to_csv(parked_noise()), tenant="  TENANT-A ")
    assert res.json()["tenant"] == "tenant-a"
    assert saved(client) == ["tenant-a"]


def test_rejected_import_does_not_save_tenant(client):
    cols = [c for c in COLUMNS if c != "Threat Category"]
    assert upload(client, to_csv(parked_noise(), columns=cols), tenant="tenant-x").status_code == 422
    assert saved(client) == []


def test_blank_tenant_is_rejected(client):
    assert upload(client, to_csv(parked_noise()), tenant="   ").status_code == 422
