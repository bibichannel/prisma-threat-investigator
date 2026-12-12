"""Overview numbers that show the impact of threats on the environment."""
from conftest import upload
from fakelog import (Event, high_allowed, inbound_blocked, inbound_exploit_with_packet, malware_dns, parked_noise,
                     proxy_noise, to_csv)


def impact(client):
    return client.get("/api/overview", params={"tenant": "tenant-a"}).json()["impact"]


def load_mix(client):
    events = (malware_dns(user="corp\\bob", n=3) + malware_dns(user="corp\\frank", n=1, day=9)
              + high_allowed(user="corp\\dave", n=2) + inbound_blocked(n=4) + proxy_noise(n=60)
              + parked_noise(n=5) + inbound_exploit_with_packet(n=2))
    upload(client, to_csv(events))


def test_likely_compromised_hosts_are_internal_entities_with_p1_cases(client):
    load_mix(client)
    im = impact(client)
    assert im["compromised_hosts"] == 3  # bob, frank (malware DNS), dave (high severity allowed)


def test_high_severity_allowed_versus_blocked(client):
    load_mix(client)
    im = impact(client)
    assert im["high_allowed"] == 2
    assert im["high_blocked"] == 4 + 2  # inbound drops + inbound resets


def test_inbound_attacks_by_target(client):
    load_mix(client)
    targets = {t["target"]: t for t in impact(client)["inbound_targets"]}
    assert targets["192.0.2.10"]["attackers"] == 4
    assert targets["192.0.2.10"]["logs"] == 4
    assert targets["192.0.2.20"]["top_threat"] == "Router Command Injection Vulnerability"


def test_severity_by_action_covers_every_log(client):
    load_mix(client)
    cells = impact(client)["severity_action"]
    assert sum(c["logs"] for c in cells) == 3 + 1 + 2 + 4 + 60 + 5 + 2
    assert {"severity": "High", "action": "alert", "logs": 2} in cells


def test_special_iocs_rank_what_matters(client):
    load_mix(client)
    iocs = {(i["type"], i["value"]): i for i in impact(client)["special_iocs"]}
    dom = iocs[("domain", "evil-cdn.test")]
    assert dom["hosts"] == 2 and dom["tier"] == "P1"
    url = iocs[("url", "http://198.51.100.9:800/bot.mipsel")]
    assert url["source"] == "packet" and url["logs"] == 2
    assert ("command", "wget") in iocs
    assert not any(v.endswith("parked-site.test") for _, v in iocs)  # noise is not special


def test_mitre_techniques_with_case_counts(client):
    load_mix(client)
    mitre = {m["technique"]: m for m in impact(client)["mitre"]}
    assert mitre["T1071.004"]["cases"] == 2
    assert mitre["T1090"]["name"] == "Proxy"


def test_placeholder_addresses_are_not_listed_as_inbound_targets(client):
    upload(client, to_csv([Event(category="info-leak", threat="HTTP Host header missing", severity="Low",
                                 user=None, src="203.0.113.90", dst=d, from_zone="untrust", action="drop")
                           for d in ("0.0.0.0", "127.0.0.1", "192.0.2.30")]))
    assert [t["target"] for t in impact(client)["inbound_targets"]] == ["192.0.2.30"]


def test_allowed_inbound_exploit_counts_target_as_likely_compromised(client):
    upload(client, to_csv([Event(category="code-execution", threat="Web Shell Upload", severity="Critical",
                                 subtype="vulnerability", user=None, src="203.0.113.70", dst="192.0.2.50",
                                 from_zone="untrust", action="alert")]))
    assert impact(client)["compromised_hosts"] == 1


def test_inbound_totals_count_distinct_targets_and_sources(client):
    load_mix(client)
    im = impact(client)
    assert im["inbound_target_count"] == 2
    assert im["inbound_source_count"] == 4 + 2


def test_logs_without_action_count_as_blocked(client):
    upload(client, to_csv([Event(category="code-execution", threat="X", severity="High", action="")]))
    assert impact(client)["high_blocked"] == 1
