"""Statistics for a period (report material) and cases that share an IOC."""
from conftest import upload
from fakelog import Event, high_allowed, malware_dns, parked_noise, to_csv


def stats(client, **params):
    r = client.get("/api/stats", params={"tenant": "tenant-a", **params})
    assert r.status_code == 200, r.text
    return r.json()


def test_period_statistics(client):
    upload(client, to_csv(malware_dns() + high_allowed() + parked_noise()))
    s = stats(client, date_from="2026-11-01", date_to="2026-11-30")
    assert s["kpis"]["logs"] == 10
    assert s["kpis"]["high_allowed"] == 2
    assert s["kpis"]["cases"]["P1"] == 2
    cats = {c["category"]: c for c in s["categories"]}
    assert cats["dns-parked"]["logs"] == 5 and cats["dns-malware"]["cases"] == 1
    assert len(s["hour_of_week"]) == 7 and all(len(row) == 24 for row in s["hour_of_week"])
    assert sum(map(sum, s["hour_of_week"])) == 10
    assert s["hour_of_week"][2][10] == 3              # 2026-11-04 is a Wednesday (Mon = 0), 10:00
    assert s["top_users"][0] == {"entity": "corp\\erin", "logs": 5}
    assert {m["technique"] for m in s["mitre"]} >= {"T1071.004"}
    assert {"severity", "action", "logs"} <= set(s["severity_action"][0])


def test_statistics_respect_the_period(client):
    upload(client, to_csv(malware_dns(day=4) + malware_dns(user="corp\\amy", day=25)))
    assert stats(client, date_from="2026-11-20", date_to="2026-11-30")["kpis"]["logs"] == 3


def test_case_lists_other_cases_with_the_same_ioc(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + malware_dns(user="corp\\amy", n=1)))
    cases = {c["entity"]: c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}
    bob = cases["corp\\bob"]
    related = client.get(f"/api/cases/{bob}").json()["related"]
    assert related == [{"id": cases["corp\\amy"], "entity": "corp\\amy", "threat": "generic:evil-cdn.test",
                        "tier": "P1", "status": "new", "actions": ["sinkhole"],
                        "shared": ["evil-cdn.test", "same threat"]}]


def test_related_cases_sharing_more_signals_come_first(client):
    from dataclasses import replace
    same_threat_only = [replace(e, file_name="elsewhere.test") for e in malware_dns(user="corp\\zoe", n=1)]
    upload(client, to_csv(malware_dns(user="corp\\bob") + same_threat_only + malware_dns(user="corp\\amy", n=1)))
    cases = {c["entity"]: c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}
    bob = cases["corp\\bob"]
    related = client.get(f"/api/cases/{bob}").json()["related"]
    assert [(r["entity"], r["shared"]) for r in related] == [
        ("corp\\amy", ["evil-cdn.test", "same threat"]), ("corp\\zoe", ["same threat"])]


def test_related_cases_list_their_firewall_actions(client):
    from dataclasses import replace
    mixed = malware_dns(user="corp\\amy", n=2)
    mixed[1] = replace(mixed[1], action="alert")
    upload(client, to_csv(malware_dns(user="corp\\bob") + mixed))
    cases = {c["entity"]: c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}
    related = client.get(f"/api/cases/{cases['corp\\bob']}").json()["related"]
    assert related[0]["actions"] == ["alert", "sinkhole"]


def test_open_related_cases_stay_reachable_after_a_bulk_close(client):
    users = [f"corp\\user{i:02d}" for i in range(46)]
    upload(client, to_csv([e for u in users for e in malware_dns(user=u, n=1)]))
    first, *_, last = [c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()]
    related = client.get(f"/api/cases/{first}").json()["related"]
    assert len(related) == 45
    closed = {r["id"] for r in related[:20]}
    assert last not in closed
    assert client.post("/api/cases/status", json={"ids": sorted(closed), "status": "tp_resolved"}).json() == {"updated": 20}
    for case_id in (first, last):  # the case itself, and another open case of the same threat
        related = client.get(f"/api/cases/{case_id}").json()["related"]
        assert {r["id"] for r in related if r["status"] == "tp_resolved"} == closed
        assert len([r for r in related if r["status"] == "new"]) == 25
