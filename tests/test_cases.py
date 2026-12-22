"""Case engine behaviour, observed through the HTTP API."""
from dataclasses import replace

import pytest

from conftest import upload
from fakelog import Event, high_allowed, inbound_blocked, malware_dns, parked_noise, proxy_noise, to_csv


def all_cases(client, **params):
    return client.get("/api/cases", params={"tenant": "tenant-a", **params}).json()


def by_category(cases, category):
    found = [c for c in cases if c["category"] == category]
    assert len(found) == 1, f"expected one {category} case, got {found}"
    return found[0]


def test_logs_of_same_user_and_threat_become_one_case(client):
    upload(client, to_csv(malware_dns(user="corp\\bob", n=3)))
    [case] = all_cases(client)
    assert case["entity"] == "corp\\bob"
    assert case["threat"] == "generic:evil-cdn.test"
    assert case["log_count"] == 3
    assert case["id"].startswith("CASE-")


def test_dns_malware_is_p1(client):
    upload(client, to_csv(malware_dns()))
    case = by_category(all_cases(client), "dns-malware")
    assert case["tier"] == "P1"
    assert 70 <= case["score"] <= 99
    assert "sinkhole" in case["reason"].lower()


def test_all_proxy_domains_of_one_user_are_one_p2_case(client):
    upload(client, to_csv(proxy_noise(user="corp\\carol", n=60)))
    case = by_category(all_cases(client), "dns-proxy")
    assert case["log_count"] == 60
    assert case["tier"] == "P2"
    assert 40 <= case["score"] <= 69


def test_high_severity_traffic_that_was_allowed_is_p1(client):
    upload(client, to_csv(high_allowed()))
    case = by_category(all_cases(client), "inline-cloud-exploit")
    assert case["tier"] == "P1"
    assert "alert" in case["reason"].lower()


@pytest.mark.parametrize("severity", ["High", "Critical"])
def test_action_allow_is_let_through_like_alert(client, severity):
    """#87: the category alone gives P3, so only "it got through" can make this P1."""
    def event(user, action):
        return replace(high_allowed()[0], user=user, severity=severity, category="sql-injection",
                       threat="SQL Injection", action=action)
    upload(client, to_csv([event("corp\\ann", "allow"), event("corp\\ben", "alert"), event("corp\\cat", "reset-both")]))
    cases = {c["entity"]: c for c in all_cases(client)}
    assert {e: c["tier"] for e, c in cases.items()} == {"corp\\ann": "P1", "corp\\ben": "P1", "corp\\cat": "P3"}
    assert cases["corp\\ann"]["score"] == cases["corp\\ben"]["score"]
    assert "traffic was allowed (action=allow)" in cases["corp\\ann"]["reason"]


def test_inbound_attack_with_action_allow_is_not_called_blocked(client):
    upload(client, to_csv([replace(inbound_blocked()[0], action="allow")]))
    [case] = all_cases(client)
    assert case["tier"] == "P1"
    assert "(blocked)" not in case["reason"]


def test_blocked_inbound_attacks_are_grouped_by_target_and_not_p1(client):
    upload(client, to_csv(inbound_blocked(n=4)))
    case = by_category(all_cases(client), "code-execution")
    assert case["entity"] == "Internet → 192.0.2.10"
    assert case["inbound"] is True
    assert case["log_count"] == 4
    assert case["tier"] == "P2"


def test_blocked_low_noise_is_p3(client):
    upload(client, to_csv(parked_noise()))
    case = by_category(all_cases(client), "dns-parked")
    assert case["tier"] == "P3"
    assert case["score"] < 40


def test_cases_are_sorted_by_score_and_filterable_by_tier(client):
    upload(client, to_csv(malware_dns() + proxy_noise() + parked_noise()))
    cases = all_cases(client)
    assert [c["score"] for c in cases] == sorted((c["score"] for c in cases), reverse=True)
    assert [c["tier"] for c in all_cases(client, tier="P2")] == ["P2"]


def test_case_ids_stay_stable_when_more_logs_arrive(client):
    upload(client, to_csv(malware_dns(n=2, day=4)))
    first = by_category(all_cases(client), "dns-malware")
    upload(client, to_csv(malware_dns(n=2, day=9)))
    again = by_category(all_cases(client), "dns-malware")
    assert again["id"] == first["id"]
    assert again["log_count"] == 4
    assert again["days"] == 2


def test_tenants_do_not_mix(client):
    upload(client, to_csv(malware_dns()), tenant="tenant-a")
    upload(client, to_csv(parked_noise()), tenant="tenant-b")
    assert [c["category"] for c in all_cases(client)] == ["dns-malware"]


def test_case_detail_has_evidence_mitre_and_playbook(client):
    upload(client, to_csv(malware_dns(n=3)))
    case_id = all_cases(client)[0]["id"]
    detail = client.get(f"/api/cases/{case_id}").json()
    assert len(detail["evidence"]) == 3
    assert detail["evidence"][0]["file_name"] == "evil-cdn.test"
    assert detail["mitre"] == "T1071.004"
    assert len(detail["playbook"]) >= 3
    assert [(i["type"], i["value"]) for i in detail["iocs"]] == [("domain", "evil-cdn.test")]


def test_unknown_case_is_404(client):
    assert client.get("/api/cases/CASE-999999").status_code == 404


@pytest.mark.parametrize("category", ["grayware", "dns-grayware", "ddns", "dns-ddns"])
def test_grayware_and_dynamic_dns_are_p2(client, category):
    upload(client, to_csv([Event(category=category, threat=f"{category}:x.test", action="sinkhole")]))
    assert by_category(all_cases(client), category)["tier"] == "P2"


def test_wildfire_virus_is_p1(client):
    upload(client, to_csv([Event(subtype="wildfire-virus", category="pe", threat="Virus/Win32.WGeneric",
                                 severity="Medium", action="reset-both", file_hash="ab" * 32)]))
    assert by_category(all_cases(client), "pe")["tier"] == "P1"


def test_plain_antivirus_hit_that_was_blocked_is_not_p1(client):
    upload(client, to_csv([Event(subtype="virus", category="pe", threat="Virus/Win32.Generic",
                                 severity="Medium", action="reset-both", file_hash="cd" * 32)]))
    assert by_category(all_cases(client), "pe")["tier"] == "P2"
