"""Policy gaps found in the logs, with evidence and a recommendation."""
from conftest import upload
from fakelog import Event, high_allowed, inbound_blocked, malware_dns, parked_noise, proxy_noise, to_csv


def gaps(client, **params):
    r = client.get("/api/gaps", params={"tenant": "tenant-a", **params})
    assert r.status_code == 200, r.text
    return {g["id"]: g for g in r.json()}


def test_high_severity_threats_let_through_by_the_profile(client):
    upload(client, to_csv(high_allowed() + malware_dns()))
    g = gaps(client)["G1"]
    assert g["severity"] == "High"
    assert (g["logs"], g["users"]) == (2, 1)
    assert g["rules"] == ["Internet Access Rule"]
    assert g["categories"] == ["inline-cloud-exploit"]
    assert len(g["case_ids"]) == 1
    assert "reset-both" in g["recommendation"]


def test_proxy_vpn_only_sinkholed(client):
    upload(client, to_csv(proxy_noise(n=60) + malware_dns()))
    g = gaps(client)["G2"]
    assert (g["logs"], g["users"]) == (60, 1)
    assert "proxy-avoidance-and-anonymizers" in g["recommendation"]
    assert "95.2%" in g["evidence"]


def test_inbound_threats_only_alerted(client):
    events = [Event(time=f"2026-11-06 02:0{i}:00 UTC", severity="Medium", subtype="vulnerability", threat="Scanner probe",
                    category="info-leak", user=None, src="203.0.113.9", dst="192.0.2.10", from_zone="untrust",
                    to_zone="trust", port="443", action="alert", rule="Inbound Rule") for i in range(3)]
    upload(client, to_csv(events + inbound_blocked()))
    g = gaps(client)["G3"]
    assert g["logs"] == 3 and g["rules"] == ["Inbound Rule"]


def test_traffic_that_looks_undecrypted(client):
    events = [Event(time="2026-11-06 09:00:00 UTC", severity="Informational", subtype="vulnerability",
                    threat="Non-RFC Compliant SSL Traffic on Port 443", category="protocol-anomaly", dst="198.51.100.20",
                    to_zone="untrust", port="443", app="ssl", action="alert") for _ in range(4)]
    upload(client, to_csv(events))
    assert gaps(client)["G4"]["logs"] == 4


def test_noise_categories_dominating(client):
    upload(client, to_csv(parked_noise(n=8) + malware_dns(n=2)))
    g = gaps(client)["G5"]
    assert g["severity"] == "Low" and g["logs"] == 8


def test_same_indicator_blocked_for_one_user_and_allowed_for_another(client):
    allowed = [Event(time="2026-11-05 10:00:00 UTC", severity="Medium", threat="generic:evil-cdn.test",
                     category="dns-malware", user="corp\\zoe", file_name="evil-cdn.test", action="alert",
                     rule="Guest Rule")]
    upload(client, to_csv(malware_dns() + allowed))
    g = gaps(client)["G6"]
    assert g["severity"] == "High"
    assert g["indicators"] == ["evil-cdn.test"]
    assert g["rules"] == ["Guest Rule"]


def test_clean_month_has_no_gaps(client):
    upload(client, to_csv(malware_dns()))
    assert gaps(client) == {}


def test_gaps_follow_the_period(client):
    upload(client, to_csv(high_allowed() + malware_dns(day=20)))
    assert "G1" not in gaps(client, date_from="2026-11-10", date_to="2026-11-30")
    assert "G1" in gaps(client, date_from="2026-11-01", date_to="2026-11-09")


def test_bad_dates_are_rejected(client):
    upload(client, to_csv(malware_dns()))
    assert client.get("/api/gaps", params={"tenant": "tenant-a", "date_from": "November"}).status_code == 422
    assert client.get("/api/stats", params={"tenant": "tenant-a", "date_to": "2026-13-01"}).status_code == 422
