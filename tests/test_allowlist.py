"""Allowlist rules (several signals combined): close every case they explain at once, and in later imports."""
from dataclasses import replace

from conftest import upload
from fakelog import high_allowed, malware_dns, to_csv


def cases_by_entity(client):
    return {c["entity"]: c for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}


EVIL = {"threat": "generic:evil-cdn.test", "domain": "evil-cdn.test"}


def allow(client, conditions, note="Checked with the customer: business site"):
    r = client.post("/api/allowlist", json={"tenant": "tenant-a", "conditions": conditions, "note": note})
    assert r.status_code == 201, r.text
    return r.json()


def test_allowlisting_a_domain_closes_every_case_it_explains(client):
    other = [replace(e, file_name="other-bad.test", threat="generic:other-bad.test") for e in malware_dns(user="corp\\amy", n=1)]
    upload(client, to_csv(malware_dns(user="corp\\bob") + malware_dns(user="corp\\amy", n=2) + other))
    result = allow(client, EVIL)
    assert result["closed"] == 2
    by_threat = {(c["entity"], c["threat"]): c for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}
    assert by_threat[("corp\\bob", "generic:evil-cdn.test")]["status"] == "false_positive"
    assert by_threat[("corp\\amy", "generic:evil-cdn.test")]["status"] == "false_positive"
    assert by_threat[("corp\\amy", "generic:other-bad.test")]["status"] == "new"
    bob_case = by_threat[("corp\\bob", "generic:evil-cdn.test")]["id"]
    events = client.get(f"/api/cases/{bob_case}").json()["events"]
    note = events[-1]["note"]
    assert "threat generic:evil-cdn.test and domain evil-cdn.test" in note and "business site" in note


def test_preview_shows_what_would_close_without_changing_anything(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + malware_dns(user="corp\\amy", n=2)))
    r = client.post("/api/allowlist/preview", json={"tenant": "tenant-a", "conditions": EVIL})
    assert r.status_code == 200, r.text
    p = r.json()
    assert p["closes"] == 2 and sorted(c["entity"] for c in p["cases"]) == ["corp\\amy", "corp\\bob"]
    assert all(c["status"] == "new" for c in cases_by_entity(client).values())


def test_a_domain_covers_its_subdomains(client):
    sub = [replace(e, file_name="cdn.good-site.test", threat="generic:cdn.good-site.test") for e in malware_dns()]
    upload(client, to_csv(sub))
    assert allow(client, {"category": "dns-malware", "domain": "good-site.test"})["closed"] == 1


def test_destination_ip_closes_outbound_cases(client):
    upload(client, to_csv(high_allowed()))
    assert allow(client, {"user": "corp\\dave", "ip": "198.51.100.7"})["closed"] == 1
    assert cases_by_entity(client)["corp\\dave"]["status"] == "false_positive"


def test_later_imports_close_matching_cases_automatically(client):
    upload(client, to_csv(malware_dns(user="corp\\bob")))
    allow(client, EVIL)
    upload(client, to_csv(malware_dns(user="corp\\zoe", n=2)), filename="second.csv")
    zoe = cases_by_entity(client)["corp\\zoe"]
    assert zoe["status"] == "false_positive" and zoe["tier"] == "P3"


def test_entries_are_listed_and_removed_without_reopening_cases(client):
    upload(client, to_csv(malware_dns()))
    entry = allow(client, EVIL)
    listed = client.get("/api/allowlist", params={"tenant": "tenant-a"}).json()
    assert [(e["conditions"], e["note"]) for e in listed] == [(EVIL, "Checked with the customer: business site")]
    assert client.delete(f"/api/allowlist/{entry['id']}").status_code == 204
    assert client.get("/api/allowlist", params={"tenant": "tenant-a"}).json() == []
    assert cases_by_entity(client)["corp\\bob"]["status"] == "false_positive"
    upload(client, to_csv(malware_dns(user="corp\\zoe")), filename="later.csv")
    assert cases_by_entity(client)["corp\\zoe"]["status"] == "new"


def test_one_indicator_alone_is_not_enough_except_a_file_hash(client):
    upload(client, to_csv(malware_dns()))
    for conditions in ({"domain": "evil-cdn.test"}, {"url": "evil-cdn.test/x"}, {},
                       {"threat": "generic:evil-cdn.test", "category": "dns-malware"}):  # no indicator or user
        r = client.post("/api/allowlist", json={"tenant": "tenant-a", "conditions": conditions})
        assert r.status_code == 422, conditions
    assert client.post("/api/allowlist", json={"tenant": "tenant-a", "conditions": {"hash": "a" * 64}}).status_code == 201


def test_a_rule_only_closes_cases_matching_every_signal(client):
    other_threat = [replace(e, threat="generic:evil-cdn-variant", category="dns-c2") for e in malware_dns(user="corp\\amy")]
    upload(client, to_csv(malware_dns(user="corp\\bob") + other_threat))
    assert allow(client, EVIL)["closed"] == 1                     # amy's case has the domain but another threat
    assert cases_by_entity(client)["corp\\amy"]["status"] == "new"


def test_bad_values_are_rejected(client):
    for conditions in ({"domain": "not a domain", "threat": "x"}, {"email": "x@y.test", "threat": "x"},
                       {"ip": "not-an-ip", "threat": "x"}, {"hash": "xyz"},
                       {"domain": "10.0.0.12", "threat": "x"}):
        r = client.post("/api/allowlist", json={"tenant": "tenant-a", "conditions": conditions})
        assert r.status_code == 422, conditions


def test_queue_can_group_cases_by_threat_across_users(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + malware_dns(user="corp\\amy", n=2) + high_allowed()))
    groups = client.get("/api/queue", params={"tenant": "tenant-a", "tier": "P1", "group_by": "threat"}).json()
    evil = next(g for g in groups if g["entity"] == "generic:evil-cdn.test")
    assert sorted(c["entity"] for c in evil["cases"]) == ["corp\\amy", "corp\\bob"]


def test_a_url_matches_only_at_a_path_or_host_boundary(client):
    def web(url, user):
        return [replace(e, url=url, file_name=None, user=user) for e in high_allowed(user=user, n=1)]
    upload(client, to_csv(web("good.test/a/page", "corp\\amy") + web("good.test/admin", "corp\\bob")
                          + web("good.test.evil.test/a", "corp\\carl")))
    threat = "Inline Cloud Analyzed CMD Injection Traffic Detection"
    preview = client.post("/api/allowlist/preview", json={"tenant": "tenant-a", "conditions": {"threat": threat, "url": "good.test/a"}}).json()
    assert [c["entity"] for c in preview["cases"]] == ["corp\\amy"]
    preview = client.post("/api/allowlist/preview", json={"tenant": "tenant-a", "conditions": {"threat": threat, "url": "good.test"}}).json()
    assert sorted(c["entity"] for c in preview["cases"]) == ["corp\\amy", "corp\\bob"]


def test_adding_a_rule_again_without_a_note_keeps_the_note(client):
    upload(client, to_csv(malware_dns()))
    allow(client, EVIL)
    allow(client, EVIL, note="")
    assert client.get("/api/allowlist", params={"tenant": "tenant-a"}).json()[0]["note"] == "Checked with the customer: business site"
