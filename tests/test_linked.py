"""Cases are escalated when the same indicator was blocked in one place but allowed in another."""
from conftest import upload
from fakelog import Event, to_csv


def cases_by_entity(client):
    return {c["entity"]: c for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}


def inbound(dst, action, severity="Low", src="203.0.113.80", threat="Web App Scanner"):
    return Event(category="info-leak", threat=threat, severity=severity, subtype="vulnerability", user=None,
                 src=src, dst=dst, from_zone="untrust", port="443", action=action)


def test_attacker_blocked_on_one_asset_but_allowed_on_another(client):
    upload(client, to_csv([inbound("192.0.2.10", "drop"), inbound("192.0.2.11", "alert")]))
    cases = cases_by_entity(client)
    leaked, blocked = cases["Internet → 192.0.2.11"], cases["Internet → 192.0.2.10"]
    assert leaked["tier"] == "P1"
    assert "203.0.113.80" in leaked["reason"] and "blocked" in leaked["reason"]
    assert blocked["tier"] == "P2"
    assert "Internet → 192.0.2.11" in blocked["reason"]


def test_file_blocked_for_one_user_but_allowed_for_another(client):
    h = "ab" * 32
    upload(client, to_csv([
        Event(category="pe", subtype="virus", threat="Virus/Win32.Generic", severity="Medium", user="corp\\bob",
              action="reset-both", file_hash=h),
        Event(category="pe", subtype="file", threat="Virus/Win32.Generic", severity="Low", user="corp\\frank",
              action="alert", file_hash=h)]))
    cases = cases_by_entity(client)
    assert cases["corp\\frank"]["tier"] == "P1"
    assert "corp\\bob" in cases["corp\\frank"]["reason"]


def test_indicator_blocked_everywhere_is_not_escalated(client):
    upload(client, to_csv([inbound("192.0.2.10", "drop"), inbound("192.0.2.11", "reset-both")]))
    assert {c["tier"] for c in cases_by_entity(client).values()} == {"P3"}


def test_noise_is_never_linked(client):
    upload(client, to_csv([
        Event(user="corp\\bob", action="sinkhole", file_name="parked-site.test"),
        Event(user="corp\\frank", action="alert", file_name="parked-site.test")]))
    assert {c["tier"] for c in cases_by_entity(client).values()} == {"P3"}


def test_false_positive_overrides_escalation(client):
    upload(client, to_csv([inbound("192.0.2.10", "drop"), inbound("192.0.2.11", "alert")]))
    leaked = cases_by_entity(client)["Internet → 192.0.2.11"]
    client.post(f"/api/cases/{leaked['id']}/status", json={"status": "false_positive"})
    upload(client, to_csv([inbound("192.0.2.11", "alert", src="203.0.113.80")]))  # re-import
    assert cases_by_entity(client)["Internet → 192.0.2.11"]["tier"] == "P3"
