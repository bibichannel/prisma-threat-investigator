"""IOC enrichment from threat-intel sources: keys, verdicts, 7-day cache, privacy guards, auto-run for P1/P2."""
import pytest

from conftest import upload, wait_for_enrichment
from fakelog import Event, high_allowed, malware_dns, parked_noise, to_csv

VT = "https://www.virustotal.com/api/v3/"


def vt_stats(malicious, harmless=60, suspicious=0):
    return {"data": {"attributes": {"last_analysis_stats": {
        "malicious": malicious, "suspicious": suspicious, "harmless": harmless, "undetected": 10}}}}


def set_keys(client, **keys):
    r = client.put("/api/settings/enrichment", json={"keys": keys})
    assert r.status_code == 200, r.text
    return r.json()


def case_id(client, entity):
    return next(c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json() if c["entity"] == entity)


def enriched(client, cid, force=False):
    r = client.post(f"/api/cases/{cid}/enrich", params={"force": force})
    assert r.status_code == 200, r.text
    return {(i["type"], i["value"]): i for i in r.json()["iocs"]}


def source(ioc, name):
    return next(s for s in ioc["enrichment"]["sources"] if s["source"] == name)


def test_settings_list_sources_and_never_return_keys(client):
    s = client.get("/api/settings/enrichment").json()
    names = {x["name"] for x in s["sources"]}
    assert {"virustotal", "abuseipdb", "otx", "urlhaus", "threatfox", "malwarebazaar", "greynoise",
            "internetdb", "rdap", "ipinfo"} <= names
    assert not next(x for x in s["sources"] if x["name"] == "virustotal")["usable"]
    after = set_keys(client, virustotal="vt-secret-123")
    assert next(x for x in after["sources"] if x["name"] == "virustotal")["usable"]
    assert "vt-secret-123" not in client.get("/api/settings/enrichment").text
    assert set_keys(client, virustotal="")["keys"]["virustotal"] is False


def test_unknown_key_name_is_rejected(client):
    assert client.put("/api/settings/enrichment", json={"keys": {"nope": "x"}}).status_code == 422


def test_case_iocs_get_a_verdict_and_results_are_cached(client, web):
    set_keys(client, virustotal="k")
    web.on(VT + "domains/evil-cdn.test", vt_stats(7))
    upload(client, to_csv(malware_dns()))
    wait_for_enrichment(client)
    cid = case_id(client, "corp\\bob")
    ioc = enriched(client, cid)[("domain", "evil-cdn.test")]
    assert ioc["enrichment"]["verdict"] == "malicious"
    assert ioc["enrichment"]["flagged_by"] == ["VirusTotal"]
    vt = source(ioc, "virustotal")
    assert vt["summary"].startswith("7/77 engines malicious")
    assert vt["link"] == "https://www.virustotal.com/gui/domain/evil-cdn.test"
    assert {r.headers.get("x-apikey") for r in web.calls if r.url.host == "www.virustotal.com"} == {"k"}
    calls = len(web.calls)
    enriched(client, cid)                       # within 7 days: from cache
    assert len(web.calls) == calls
    enriched(client, cid, force=True)           # "refresh" ignores the cache
    assert len(web.calls) > calls
    assert client.get(f"/api/cases/{cid}").json()["iocs"][0]["enrichment"]["verdict"] == "malicious"


def test_cache_expires_after_seven_days(client, web, clock):
    set_keys(client, virustotal="k")
    upload(client, to_csv(malware_dns()))
    wait_for_enrichment(client)
    cid = case_id(client, "corp\\bob")
    enriched(client, cid)
    calls = len(web.calls)
    clock.advance(days=8)
    enriched(client, cid)
    assert len(web.calls) > calls


def test_sources_without_a_key_are_skipped(client, web):
    upload(client, to_csv(high_allowed()))
    wait_for_enrichment(client)
    web.calls.clear()
    enriched(client, case_id(client, "corp\\dave"), force=True)
    hosts = set(web.hosts())
    assert "www.virustotal.com" not in hosts and "api.abuseipdb.com" not in hosts
    assert {"internetdb.shodan.io", "otx.alienvault.com", "rdap.org"} <= hosts   # no key needed


def test_private_ips_and_internal_domains_are_never_sent(client, web):
    client.put("/api/settings/enrichment", json={"internal_suffixes": ["corp.test"]})
    events = [Event(time="2026-11-05 10:00:00 UTC", severity="High", category="dns-malware", threat="x:dc1.corp.test",
                    user="corp\\frank", file_name="dc1.corp.test", action="alert", dst="10.9.9.9", to_zone="trust")]
    upload(client, to_csv(events))
    wait_for_enrichment(client)
    web.calls.clear()
    iocs = enriched(client, case_id(client, "corp\\frank"), force=True)
    assert web.calls == []
    assert iocs[("domain", "dc1.corp.test")]["enrichment"] is None
    assert iocs[("domain", "dc1.corp.test")]["shareable"] is False


def test_usernames_are_never_sent(client, web):
    set_keys(client, virustotal="k", abusech="k", abuseipdb="k", ipinfo="k", otx="k", greynoise="k")
    upload(client, to_csv(malware_dns() + high_allowed()))
    wait_for_enrichment(client)
    for cid in (case_id(client, "corp\\bob"), case_id(client, "corp\\dave")):
        enriched(client, cid, force=True)
    sent = " ".join(str(r.url) + r.content.decode(errors="ignore") for r in web.calls).lower()
    assert web.calls and "bob" not in sent and "dave" not in sent and "corp%5c" not in sent


def test_rate_limit_is_reported_and_retried_next_time(client, web):
    set_keys(client, virustotal="k")
    upload(client, to_csv(malware_dns()))
    wait_for_enrichment(client)
    cid = case_id(client, "corp\\bob")
    web.on(VT, {"error": {"code": "QuotaExceededError"}}, status=429)
    vt = source(enriched(client, cid, force=True)[("domain", "evil-cdn.test")], "virustotal")
    assert vt["error"] == "rate limited"
    web.on(VT, vt_stats(0, harmless=70))
    vt = source(enriched(client, cid)[("domain", "evil-cdn.test")], "virustotal")
    assert (vt["error"], vt["verdict"]) == (None, "harmless")


def test_auto_enrichment_after_import_covers_p1_and_p2_only(client, web):
    upload(client, to_csv(high_allowed() + parked_noise()))
    status = wait_for_enrichment(client)
    assert status["done"] == status["total"] >= 1
    assert "198.51.100.7" in " ".join(str(r.url) for r in web.calls)       # P1 case IP
    assert all("parked-site.test" not in str(r.url) for r in web.calls)    # P3 case domain


def test_auto_enrichment_can_be_turned_off(client, web):
    client.put("/api/settings/enrichment", json={"auto_enrich": False})
    upload(client, to_csv(high_allowed()))
    assert wait_for_enrichment(client)["total"] == 0
    assert web.calls == []


def test_manual_run_for_a_tenant(client, web):
    client.put("/api/settings/enrichment", json={"auto_enrich": False})
    upload(client, to_csv(high_allowed()))
    assert client.post("/api/enrich/run", json={"tenant": "tenant-a"}).status_code == 202
    assert wait_for_enrichment(client)["total"] >= 1
    assert web.calls


IP = ("ip", "198.51.100.7")


@pytest.mark.parametrize("name,key,url,body,verdict,summary", [
    ("abuseipdb", "abuseipdb", "https://api.abuseipdb.com/api/v2/check",
     {"data": {"abuseConfidenceScore": 100, "totalReports": 523, "isp": "Example ISP", "countryCode": "NL",
               "usageType": "Data Center/Web Hosting/Transit", "isTor": True}},
     "malicious", "confidence 100% · 523 reports"),
    ("otx", None, "https://otx.alienvault.com/api/v1/indicators/IPv4/198.51.100.7/general",
     {"pulse_info": {"count": 6}}, "suspicious", "6 pulses"),
    ("greynoise", None, "https://api.greynoise.io/v3/community/198.51.100.7",
     {"noise": True, "riot": False, "classification": "malicious", "last_seen": "2026-11-30"},
     "malicious", "internet scanner · malicious"),
    ("greynoise", None, "https://api.greynoise.io/v3/community/198.51.100.7",
     {"noise": False, "riot": True, "classification": "benign", "name": "Example CDN"},
     "harmless", "known business service · Example CDN"),
    ("internetdb", None, "https://internetdb.shodan.io/198.51.100.7",
     {"ports": [22, 80], "vulns": ["CVE-2024-0001"], "tags": ["self-signed"], "hostnames": []},
     "unknown", "ports 22, 80 · 1 CVEs · tags self-signed"),
    ("ipinfo", "ipinfo", "https://api.ipinfo.io/lite/198.51.100.7",
     {"asn": "AS64500", "as_name": "Example Hosting", "country": "Netherlands"},
     "unknown", "AS64500 · Example Hosting · Netherlands"),
    ("threatfox", "abusech", "https://threatfox-api.abuse.ch/api/v1/",
     {"query_status": "ok", "data": [{"id": "42", "malware_printable": "Mirai", "threat_type": "botnet_cc",
                                      "confidence_level": 90}]},
     "malicious", "Mirai · botnet_cc · confidence 90%"),
    ("urlhaus", "abusech", "https://urlhaus-api.abuse.ch/v1/host/",
     {"query_status": "ok", "url_count": 12, "urlhaus_reference": "https://urlhaus.abuse.ch/host/198.51.100.7/"},
     "malicious", "12 malware URLs on this host"),
])
def test_each_ip_source_maps_its_answer(client, web, name, key, url, body, verdict, summary):
    if key:
        set_keys(client, **{key: "k"})
    client.put("/api/settings/enrichment", json={"auto_enrich": False})
    upload(client, to_csv(high_allowed()))
    web.on(url, body)
    s = source(enriched(client, case_id(client, "corp\\dave"))[IP], name)
    assert (s["verdict"], s["error"]) == (verdict, None)
    assert s["summary"].startswith(summary)


def test_hash_and_url_sources(client, web):
    sha = "a" * 64
    set_keys(client, abusech="k", virustotal="k")
    client.put("/api/settings/enrichment", json={"auto_enrich": False})
    events = [Event(time="2026-11-05 10:00:00 UTC", severity="High", subtype="wildfire-virus", category="malware",
                    threat="Virus/Win32.test", user="corp\\gina", dst="198.51.100.8", to_zone="untrust",
                    file_name="invoice.exe", file_hash=sha, url="dl.bad.test/invoice.exe", action="alert")]
    upload(client, to_csv(events))
    web.on("https://mb-api.abuse.ch/api/v1/", {"query_status": "ok", "data": [
        {"sha256_hash": sha, "signature": "AgentTesla", "file_type": "exe"}]})
    web.on(VT + "files/" + sha, vt_stats(40))
    iocs = enriched(client, case_id(client, "corp\\gina"))
    h = iocs[("hash", sha)]
    assert source(h, "malwarebazaar")["summary"] == "AgentTesla · exe"
    assert h["enrichment"]["verdict"] == "malicious"
    assert set(h["enrichment"]["flagged_by"]) == {"VirusTotal", "MalwareBazaar (abuse.ch)"}


def test_newly_registered_domain_is_suspicious(client, web):  # clock: 2026-12-12
    client.put("/api/settings/enrichment", json={"auto_enrich": False})
    upload(client, to_csv(malware_dns()))
    web.on("https://rdap.org/domain/evil-cdn.test", {
        "events": [{"eventAction": "registration", "eventDate": "2026-12-01T00:00:00Z"}],
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]]}]})
    s = source(enriched(client, case_id(client, "corp\\bob"))[("domain", "evil-cdn.test")], "rdap")
    assert s["verdict"] == "suspicious"
    assert s["summary"] == "registered 2026-12-01 (11 days ago) · newly registered · Example Registrar"


def test_background_run_paces_virustotal_for_the_free_tier(client, web, sleeps):
    set_keys(client, virustotal="k")
    events = high_allowed() + [Event(time="2026-11-05 12:00:00 UTC", severity="High", subtype="vulnerability",
                                     threat="Other exploit", category="inline-cloud-exploit", user="corp\\dave",
                                     dst="198.51.100.99", to_zone="untrust", port="443", action="alert")]
    upload(client, to_csv(events))
    wait_for_enrichment(client)
    assert [r.url.host for r in web.calls].count("www.virustotal.com") == 2
    assert any(s > 10 for s in sleeps)     # ~15 s between VirusTotal calls (4 per minute)


def test_ipv4_mapped_ipv6_addresses_are_not_sent(client, web):
    events = [Event(time="2026-11-05 10:00:00 UTC", severity="High", subtype="vulnerability", threat="x",
                    category="inline-cloud-exploit", user="corp\\hank", dst="::ffff:10.1.2.3", to_zone="untrust",
                    port="443", action="alert")]
    upload(client, to_csv(events))
    wait_for_enrichment(client)
    web.calls.clear()
    enriched(client, case_id(client, "corp\\hank"), force=True)
    assert web.calls == []


def test_url_query_strings_are_not_sent(client, web):
    set_keys(client, virustotal="k", abusech="k")
    client.put("/api/settings/enrichment", json={"auto_enrich": False})
    events = [Event(time="2026-11-05 10:00:00 UTC", severity="High", subtype="url", category="phishing",
                    threat="phish", user="corp\\ivan", dst="198.51.100.8", to_zone="untrust", port="443",
                    url="login.bad.test/reset?user=ivan&token=secret", action="alert")]
    upload(client, to_csv(events))
    enriched(client, case_id(client, "corp\\ivan"))
    sent = " ".join(str(r.url) + r.content.decode(errors="ignore") for r in web.calls)
    assert web.calls and "token" not in sent and "ivan" not in sent


def test_background_run_checks_allowed_p1_iocs_before_blocked_ones(client, web):
    from fakelog import inbound_blocked
    # P1 sinkholed domain (score 86, blocked), P1 allowed outbound IP (score 84), P2 blocked inbound attackers
    upload(client, to_csv(malware_dns() + inbound_blocked() + high_allowed()))
    wait_for_enrichment(client)
    order = [r.url.path.rsplit("/", 1)[-1] for r in web.calls if r.url.host == "rdap.org"]
    assert order[:2] == ["198.51.100.7", "evil-cdn.test"]          # allowed before blocked, P1 before P2
    assert set(order[2:]) == {f"203.0.113.{i}" for i in range(1, 5)}


def test_background_run_leaves_part_of_the_daily_quota_for_manual_lookups(client, web, monkeypatch):
    from pti import enrich
    monkeypatch.setitem(enrich.DAILY_LIMITS, "virustotal", 5)      # background may use 80% = 4 a day
    from fakelog import inbound_blocked
    set_keys(client, virustotal="k")
    upload(client, to_csv(inbound_blocked(n=8)))
    status = wait_for_enrichment(client)
    assert [r.url.host for r in web.calls].count("www.virustotal.com") == 4
    assert "daily quota" in status["errors"]["virustotal"]


def test_customer_ip_ranges_are_never_sent(client, web):
    r = client.put("/api/settings/enrichment", json={"customer_networks": ["198.51.100.0/28"]})
    assert r.json()["customer_networks"] == ["198.51.100.0/28"]
    upload(client, to_csv(high_allowed()))                       # target 198.51.100.7 is in the customer's range
    wait_for_enrichment(client)
    assert all("198.51.100.7" not in str(r.url) for r in web.calls)
    assert client.put("/api/settings/enrichment", json={"customer_networks": ["nope"]}).status_code == 422


def run_background(client):
    """Start a background run and wait for its final status."""
    assert client.post("/api/enrich/run", json={"tenant": "tenant-a"}).status_code == 202
    return wait_for_enrichment(client)


def rdap_ips(web):
    return [r.url.path.rsplit("/", 1)[-1] for r in web.calls if r.url.host == "rdap.org"]


def test_greynoise_is_only_asked_on_demand(client, web):
    web.on("https://api.greynoise.io/v3/community/198.51.100.7",
           {"classification": "malicious", "noise": True, "riot": False, "name": "unknown"})
    upload(client, to_csv(high_allowed()))
    status = wait_for_enrichment(client)
    assert "rdap.org" in web.hosts() and "api.greynoise.io" not in web.hosts()
    assert "greynoise" not in status["errors"]
    assert source(enriched(client, case_id(client, "corp\\dave"))[IP], "greynoise")["verdict"] == "malicious"
    assert web.hosts().count("api.greynoise.io") == 1


def test_background_runs_work_through_every_ioc_when_there_are_more_than_the_cap(client, web, monkeypatch):
    from fakelog import inbound_blocked
    from pti import enrich
    monkeypatch.setattr(enrich, "JOB_LIMIT", 2)
    upload(client, to_csv(inbound_blocked(n=5)))
    wait_for_enrichment(client)
    assert [run_background(client)["total"] for _ in range(3)] == [2, 1, 0]
    assert sorted(rdap_ips(web)) == [f"203.0.113.{i}" for i in range(1, 6)]     # each one once


def test_failed_lookups_are_retried_after_iocs_never_checked(client, web, monkeypatch):
    from fakelog import inbound_blocked
    from pti import enrich
    monkeypatch.setattr(enrich, "JOB_LIMIT", 2)
    web.on("https://rdap.org/", {}, status=500)                # a source that keeps failing
    upload(client, to_csv(inbound_blocked(n=4)))
    wait_for_enrichment(client)
    first = rdap_ips(web)
    web.calls.clear()
    run_background(client)
    assert len(first) == 2 and not set(rdap_ips(web)) & set(first)
    web.calls.clear()
    run_background(client)                                     # nothing new left: now the failed ones
    assert rdap_ips(web) == first


def test_background_runs_reach_the_iocs_after_the_busiest_of_a_case(client, web, monkeypatch):
    from dataclasses import replace

    from fakelog import inbound_blocked
    from pti import cases
    monkeypatch.setattr(cases, "ENRICH_LIMIT", 2)
    p1 = [replace(high_allowed(n=1)[0], dst=f"198.51.100.{i}") for i in range(1, 6)]
    upload(client, to_csv(p1 + inbound_blocked(n=3)))                 # one P1 and one P2 case
    wait_for_enrichment(client)
    asked = rdap_ips(web)
    assert sorted(asked) == sorted([f"198.51.100.{i}" for i in range(1, 6)] + [f"203.0.113.{i}" for i in range(1, 4)])
    # the busiest of every case first, the P1 case before the P2 case; then the rest in the same order
    assert [ip.split(".")[0] for ip in asked] == ["198"] * 2 + ["203"] * 2 + ["198"] * 3 + ["203"]
