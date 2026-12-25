"""Policy gaps found in the logs, with evidence and a recommendation."""
from dataclasses import replace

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
    invalid_requests = [replace(e, category="dns-benign", action="drop") for e in inbound_blocked()]   # not lookups
    upload(client, to_csv(parked_noise(n=8) + malware_dns(n=2) + invalid_requests))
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


def reduction(client, **params):
    r = client.get("/api/gaps/reduction", params={"tenant": "tenant-a", **params})
    assert r.status_code == 200, r.text
    return r.json()


def test_each_gap_estimates_what_its_fix_would_have_reduced(client):
    upload(client, to_csv(high_allowed() + proxy_noise(n=60) + malware_dns()))
    g = gaps(client)
    # Blocking the High/Critical threats stops the events getting through; they are still logged, as blocked.
    assert g["G1"]["reduction"] == {"events": 0, "allowed": 2, "high_allowed": 2, "cases": 1}
    # Blocking the proxy/VPN category removes the DNS events and the proxy case.
    assert g["G2"]["reduction"] == {"events": 60, "allowed": 0, "high_allowed": 0, "cases": 1}


def test_noise_and_decryption_gaps_reduce_alerts_not_allowed_traffic(client):
    events = [Event(time="2026-11-06 09:00:00 UTC", severity="Informational", subtype="vulnerability",
                    threat="Non-RFC Compliant SSL Traffic on Port 443", category="protocol-anomaly", dst="198.51.100.20",
                    to_zone="untrust", port="443", app="ssl", action="alert") for _ in range(4)]
    upload(client, to_csv(events + parked_noise(n=8) + malware_dns(n=2)))
    g = gaps(client)
    assert g["G4"]["reduction"] == {"events": 0, "allowed": 0, "high_allowed": 0, "cases": 0}  # adds visibility
    assert g["G5"]["reduction"] == {"events": 12, "allowed": 0, "high_allowed": 0, "cases": 2}


def test_total_reduction_counts_a_log_once(client):
    from dataclasses import replace
    blocked_elsewhere = [replace(e, action="reset-both", location="Other Region", user="corp\\zoe")
                         for e in high_allowed()]
    upload(client, to_csv(high_allowed() + blocked_elsewhere + proxy_noise(n=60)))
    g = gaps(client)
    assert g["G1"]["reduction"]["allowed"] == 2 and g["G7"]["reduction"]["allowed"] == 2   # the same 2 logs
    assert reduction(client) == {"events": 60, "allowed": 2, "high_allowed": 2, "cases": 2}
    assert reduction(client, ids=["G1", "G7"]) == {"events": 0, "allowed": 2, "high_allowed": 2, "cases": 1}


def test_total_reduction_follows_the_period(client):
    upload(client, to_csv(high_allowed() + malware_dns(day=20)))
    assert reduction(client, date_from="2026-11-10", date_to="2026-11-30")["allowed"] == 0
    assert reduction(client, date_from="2026-11-01", date_to="2026-11-09")["allowed"] == 2
