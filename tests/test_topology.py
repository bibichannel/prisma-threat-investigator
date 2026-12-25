"""Related cases as a topology: cases, their threats and the indicators they share, with what the firewall did."""
from dataclasses import replace

from conftest import upload
from fakelog import Event, malware_dns, to_csv


def zoe_allowed(n=1):
    return [Event(time=f"2026-11-05 10:0{i}:00 UTC", severity="Medium", threat="generic:evil-cdn.test",
                  category="dns-malware", user="corp\\zoe", src="10.1.0.60", file_name="evil-cdn.test",
                  action="alert", rule="Guest Rule") for i in range(n)]


def case_ids(client):
    return {c["entity"]: c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}


def topology(client, case_id):
    r = client.get(f"/api/cases/{case_id}/topology")
    assert r.status_code == 200, r.text
    return r.json()


def test_cases_threats_and_shared_indicators(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + malware_dns(user="corp\\amy", n=1) + zoe_allowed(2)))
    ids = case_ids(client)
    t = topology(client, ids["corp\\bob"])
    assert [(c["id"], c["entity"], c["self"]) for c in t["cases"]] == [
        (ids["corp\\bob"], "corp\\bob", True), (ids["corp\\zoe"], "corp\\zoe", False),
        (ids["corp\\amy"], "corp\\amy", False)]                       # this case first, then the related order
    assert t["threats"] == [{"threat": "generic:evil-cdn.test", "category": "dns-malware", "mitre": "T1071.004",
                             "mitre_name": "Application Layer Protocol: DNS"}]
    assert [(i["type"], i["value"]) for i in t["indicators"]] == [("domain", "evil-cdn.test")]
    edges = {(e["case"], e["outcome"]): e["logs"] for e in t["case_threat"]}
    assert edges == {(ids["corp\\bob"], "sinkhole"): 3, (ids["corp\\amy"], "sinkhole"): 1,
                     (ids["corp\\zoe"], "allowed"): 2}
    assert t["threat_indicator"] == [{"threat": "generic:evil-cdn.test", "indicator": "evil-cdn.test", "logs": 6}]


def test_indicator_summary_and_paths_let_through(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + malware_dns(user="corp\\amy", n=1) + zoe_allowed(2)))
    ids = case_ids(client)
    t = topology(client, ids["corp\\amy"])
    row = t["indicators"][0]
    assert (row["cases"], row["allowed"], row["stopped"], row["allowed_by"]) == (3, 2, 4, ["corp\\zoe"])
    assert t["let_through"] == [{"case": ids["corp\\zoe"], "entity": "corp\\zoe", "indicator": "evil-cdn.test",
                                 "logs": 2, "rules": ["Guest Rule"]}]


def test_case_without_related_cases_is_a_single_node(client):
    upload(client, to_csv(malware_dns(user="corp\\bob")))
    t = topology(client, case_ids(client)["corp\\bob"])
    assert len(t["cases"]) == 1 and t["indicators"] == [] and t["let_through"] == []


def test_cases_with_only_the_same_threat_link_through_the_threat(client):
    elsewhere = [replace(e, file_name="other-cdn.test") for e in malware_dns(user="corp\\amy", n=2)]
    upload(client, to_csv(malware_dns(user="corp\\bob") + elsewhere))
    ids = case_ids(client)
    t = topology(client, ids["corp\\bob"])
    assert {c["entity"] for c in t["cases"]} == {"corp\\bob", "corp\\amy"}
    assert t["indicators"] == []                                       # no shared indicator, only the signature
    assert {(e["case"], e["logs"]) for e in t["case_threat"]} == {(ids["corp\\bob"], 3), (ids["corp\\amy"], 2)}


def test_unknown_case_is_404(client):
    assert client.get("/api/cases/CASE-999999/topology").status_code == 404


def test_topology_keeps_the_20_related_cases_sharing_most_signals(client):
    upload(client, to_csv([e for i in range(30) for e in malware_dns(user=f"corp\\user{i:02d}", n=1)]))
    case_id = client.get("/api/cases", params={"tenant": "tenant-a"}).json()[0]["id"]
    related = [r["id"] for r in client.get(f"/api/cases/{case_id}").json()["related"]]
    assert len(related) == 29
    shown = [c["id"] for c in client.get(f"/api/cases/{case_id}/topology").json()["cases"]]
    assert shown == [case_id, *related[:20]]
