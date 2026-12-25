"""Global search over cases and raw logs, and the queue filters."""
from dataclasses import replace

from conftest import upload
from fakelog import (high_allowed, inbound_blocked, inbound_exploit_with_packet, malware_dns, parked_noise,
                     proxy_noise, to_csv)


def load(client):
    upload(client, to_csv(malware_dns(user="corp\\bob", n=3, day=4) + high_allowed(user="corp\\dave")
                          + inbound_blocked(n=4) + parked_noise(n=5)), tenant="tenant-a")
    upload(client, to_csv(malware_dns(user="corp\\zed", n=2, day=20)), tenant="tenant-b")


def search(client, q, **params):
    res = client.get("/api/search", params={"q": q, **params})
    assert res.status_code == 200
    return res.json()


def test_ip_search_finds_logs_and_their_cases(client):
    load(client)
    r = search(client, "203.0.113.2")
    assert r["kind"] == "ip"
    assert r["total_logs"] == 1
    assert r["logs"][0]["source_address"] == "203.0.113.2"
    assert r["logs"][0]["case_id"] == r["cases"][0]["id"]
    assert r["cases"][0]["entity"] == "Internet → 192.0.2.10"


def test_domain_search_spans_tenants_unless_filtered(client):
    load(client)
    r = search(client, "evil-cdn.test")
    assert r["kind"] == "domain"
    assert {c["entity"] for c in r["cases"]} == {"corp\\bob", "corp\\zed"}
    assert r["total_logs"] == 5
    only_a = search(client, "evil-cdn.test", tenant="tenant-a")
    assert {c["entity"] for c in only_a["cases"]} == {"corp\\bob"}


def test_case_id_search(client):
    load(client)
    cid = client.get("/api/cases", params={"tenant": "tenant-a"}).json()[0]["id"]
    r = search(client, cid.lower())
    assert r["kind"] == "case"
    assert [c["id"] for c in r["cases"]] == [cid]


def test_hash_search(client):
    h = "ef" * 32
    from fakelog import Event
    upload(client, to_csv([Event(category="pe", subtype="virus", threat="Virus/Win32.Generic", file_hash=h,
                                 action="reset-both", severity="Medium")]))
    r = search(client, h.upper())
    assert r["kind"] == "hash" and r["total_logs"] == 1


def test_text_search_matches_user_and_threat_name(client):
    load(client)
    assert {c["entity"] for c in search(client, "dave")["cases"]} == {"corp\\dave"}
    assert search(client, "router remote code")["total_logs"] == 4


def test_search_filters_by_date_action_and_tier(client):
    load(client)
    assert search(client, "evil-cdn.test", date_from="2026-11-10")["total_logs"] == 2
    assert search(client, "evil-cdn.test", date_to="2026-11-10")["total_logs"] == 3
    assert search(client, "corp", action="alert")["total_logs"] == 2
    assert {c["tier"] for c in search(client, "corp", tier="P3")["cases"]} == {"P3"}


def test_search_matches_payload_text_of_packets(client):
    upload(client, to_csv(inbound_exploit_with_packet(n=2)))
    r = search(client, "bot.mipsel")
    assert r["total_logs"] == 2


def test_blank_query_is_rejected(client):
    assert client.get("/api/search", params={"q": "  "}).status_code == 422


def test_queue_filters_by_category_action_and_period(client):
    load(client)
    upload(client, to_csv(proxy_noise(n=60)), tenant="tenant-a")
    q = lambda **p: client.get("/api/queue", params={"tenant": "tenant-a", **p}).json()
    assert {g["entity"] for g in q(category="dns-proxy")} == {"corp\\carol"}
    assert {g["entity"] for g in q(action="alert")} == {"corp\\dave"}
    assert "corp\\bob" not in {g["entity"] for g in q(date_from="2026-11-05")}


def test_ip_search_also_matches_packet_payloads(client):
    upload(client, to_csv(inbound_exploit_with_packet(n=2)))
    assert search(client, "198.51.100.9")["total_logs"] == 2


def load_with_deleted_logs(client):
    """An old user case and an old inbound case whose logs retention deleted, and a newer case that has its logs."""
    old = malware_dns(user="corp\\old", n=2, day=4) + inbound_blocked(n=4)
    upload(client, to_csv([replace(e, time=e.time.replace("2026-11", "2026-06")) for e in old]))
    upload(client, to_csv(malware_dns(user="corp\\new", n=1, day=20)))
    return {c["entity"]: c for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}


def test_cases_whose_logs_were_deleted_are_found_by_what_the_case_keeps(client):
    cases = load_with_deleted_logs(client)
    old, target = cases["corp\\old"], cases["Internet → 192.0.2.10"]
    for q, found in ((old["id"].lower(), old), ("corp\\old", old), ("192.0.2.10", target), (target["threat"], target)):
        r = search(client, q)
        assert ([c["id"] for c in r["cases"]], r["total_logs"], r["logs"]) == ([found["id"]], 0, []), q
    r = search(client, old["threat"])
    assert {c["entity"] for c in r["cases"]} == {"corp\\old", "corp\\new"}
    assert {l["source_user"] for l in r["logs"]} == {"corp\\new"}
    assert search(client, "192.0.2.1")["cases"] == []  # an address is matched whole


def test_filters_apply_to_cases_whose_logs_were_deleted(client):
    old = load_with_deleted_logs(client)["corp\\old"]
    found = lambda **p: [c["id"] for c in search(client, "corp\\old", **p)["cases"]]
    same = {"tenant": "tenant-a", "tier": old["tier"], "action": old["actions"][0],
            "date_from": "2026-06-01", "date_to": "2026-06-30"}
    assert found(**same) == [old["id"]]
    for other in ({"tenant": "tenant-b"}, {"tier": "P1" if old["tier"] != "P1" else "P3"}, {"action": "alert"},
                  {"date_from": "2026-07-01"}, {"date_to": "2026-05-31"}):
        assert found(**{**same, **other}) == [], other
