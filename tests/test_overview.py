"""Queue (grouped by user/host) and overview, observed through the HTTP API."""
from conftest import upload
from fakelog import high_allowed, malware_dns, parked_noise, proxy_noise, to_csv


def test_queue_groups_cases_by_entity_worst_first(client):
    events = malware_dns(user="corp\\bob") + high_allowed(user="corp\\bob") + parked_noise(user="corp\\erin")
    upload(client, to_csv(events))
    groups = client.get("/api/queue", params={"tenant": "tenant-a"}).json()
    assert [g["entity"] for g in groups] == ["corp\\bob", "corp\\erin"]
    bob = groups[0]
    assert len(bob["cases"]) == 2
    assert bob["max_score"] == max(c["score"] for c in bob["cases"])
    assert bob["log_count"] == 5
    assert bob["tiers"] == ["P1"]


def test_queue_filtered_by_tier_keeps_only_matching_cases(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + parked_noise(user="corp\\bob")))
    groups = client.get("/api/queue", params={"tenant": "tenant-a", "tier": "P3"}).json()
    assert [c["category"] for c in groups[0]["cases"]] == ["dns-parked"]


def test_queue_search_matches_entity_threat_or_case_id(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + proxy_noise(user="corp\\carol")))
    found = client.get("/api/queue", params={"tenant": "tenant-a", "q": "evil-cdn"}).json()
    assert [g["entity"] for g in found] == ["corp\\bob"]
    found = client.get("/api/queue", params={"tenant": "tenant-a", "q": "CAROL"}).json()
    assert [g["entity"] for g in found] == ["corp\\carol"]


def test_overview_counts_logs_cases_and_noise(client):
    upload(client, to_csv(malware_dns(n=3) + proxy_noise(user="corp\\carol", n=60) + parked_noise(n=5)))
    ov = client.get("/api/overview", params={"tenant": "tenant-a"}).json()
    assert ov["logs"] == 68
    assert ov["cases"] == {"P1": 1, "P2": 1, "P3": 1}
    assert ov["tier_logs"] == {"P1": 3, "P2": 60, "P3": 5}
    assert ov["top_entities"][0] == {"entity": "corp\\carol", "logs": 60}
    assert len(ov["daily"]) > 0
    assert {"day", "P1", "P2", "P3"} <= set(ov["daily"][0])


def test_overview_lists_tenants_with_data(client):
    upload(client, to_csv(malware_dns()), tenant="tenant-a")
    upload(client, to_csv(parked_noise()), tenant="tenant-b")
    tenants = client.get("/api/tenants").json()
    assert {t["tenant"]: t["logs"] for t in tenants} == {"tenant-a": 3, "tenant-b": 5}


def test_triage_counts_p1_p2_cases_with_a_verdict(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + high_allowed(user="corp\\dave") + parked_noise()))
    cases = {c["entity"]: c["id"] for g in client.get("/api/queue", params={"tenant": "tenant-a"}).json() for c in g["cases"]}
    client.post("/api/cases/status", json={"ids": [cases["corp\\bob"]], "status": "benign", "note": "test"})
    t = client.get("/api/triage", params={"tenant": "tenant-a"}).json()
    assert (t["open_p1_p2"], t["decided"], t["p1_p2_total"]) == (1, 1, 2)
