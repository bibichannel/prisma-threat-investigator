"""Source User normalisation, base-domain grouping of queried domains, IOCs over every log of a case,
queue search by domain and the per-case traffic flow."""
from dataclasses import replace

import httpx

from conftest import upload
from fakelog import Event, inbound_blocked, malware_dns, to_csv
from pti import db
from pti.app import create_app
from fastapi.testclient import TestClient


def cases_of(client, **params):
    return client.get("/api/cases", params={"tenant": "tenant-a", **params}).json()


def detail(client, case_id):
    return client.get(f"/api/cases/{case_id}").json()


def proxy_domains(user="corp\\carol", hosts=(), n_each=1, src="10.1.0.30"):
    """dns-proxy events; the queried host is in "File Name", as in real exports."""
    return [Event(time=f"2026-11-{1 + (i + j) % 20:02d} 08:{(i * 7 + j) % 60:02d}:00 UTC", threat="Proxy:generic",
                  category="dns-proxy", user=user, src=src, action="sinkhole", file_name=h)
            for i, h in enumerate(hosts) for j in range(n_each)]


# ---- Source User -----------------------------------------------------------------------

def test_spellings_of_one_account_form_one_case(client):
    events = malware_dns(n=4)
    events = [replace(e, user=u) for e, u in zip(events, ["CORP\\Bob", "corp\\bob", " corp\\BOB ", "bob@corp.example.test"])]
    upload(client, to_csv(events))
    [case] = cases_of(client)
    assert case["entity"] == "corp\\bob"
    assert case["log_count"] == 4


def test_same_name_under_two_domain_prefixes_stays_two_people(client):
    events = [replace(e, user=u) for e, u in zip(malware_dns(n=2), ["corp\\bob", "lab\\bob"])]
    upload(client, to_csv(events))
    assert sorted(c["entity"] for c in cases_of(client)) == ["corp\\bob", "lab\\bob"]


def test_ip_and_port_in_source_user_is_not_a_person(client):
    events = [replace(e, user=u) for e, u in zip(malware_dns(n=3), ["198.51.100.5:51234", "198.51.100.6:40000", ""])]
    upload(client, to_csv(events))
    [case] = cases_of(client)
    assert case["entity"] == "10.1.0.20"  # falls back to the source address
    assert case["log_count"] == 3


def test_allowlist_user_signal_accepts_any_spelling(client):
    upload(client, to_csv(malware_dns(user="CORP\\Bob")))
    [case] = cases_of(client)
    r = client.post("/api/allowlist", json={"tenant": "tenant-a", "note": "lab test",
                                            "conditions": {"user": "bob@corp.example.test",
                                                           "threat": "generic:evil-cdn.test"}})
    assert r.status_code == 201, r.text
    assert detail(client, case["id"])["status"] == "benign"


def _app(path, web, clock):
    return TestClient(create_app(db_path=path, clock=clock, http_factory=lambda _verify: httpx.Client(transport=httpx.MockTransport(web))))


def _as_before_normalisation(path, sql: list[tuple[str, list]]):
    """Exception to "tests go through the HTTP API": a database written by an older version cannot be produced
    through today's API, so the old shape is restored with SQL between two app starts."""
    con = db.connect(path)
    for statement, params in sql:
        con.execute(statement, params)
    con.close()


def _legacy_twin(case_id, entity, status="new"):
    """A second case for the same logs under an old spelling of the user."""
    return ("""INSERT INTO cases (id, case_key, tenant, entity, category, threat, inbound, tier, score, reason,
               log_count, days, status, verdict_log_count) SELECT ?, ?, tenant, ?, category, threat, inbound, tier,
               score, reason, 1, 1, ?, CASE WHEN ? = 'new' THEN NULL ELSE 1 END FROM cases WHERE id = ?""",
            [f"CASE-9{case_id[-5:]}", f'["tenant-a", "{entity}", "x", "y"]', entity, status, status, case_id])


def test_cases_from_before_normalisation_are_merged_keeping_the_verdict(tmp_path, web, clock):
    path = tmp_path / "old.duckdb"
    with _app(path, web, clock) as c:
        upload(c, to_csv(malware_dns(user="corp\\bob", n=2)))
        [case] = cases_of(c)
        c.post(f"/api/cases/{case['id']}/status", json={"status": "investigating", "note": "checking"})
        rid = c.post("/api/reports", json={"tenant": "tenant-a", "month": "2026-11"}).json()["id"]
    twin = f"CASE-9{case['id'][-5:]}"
    _as_before_normalisation(path, [
        ("UPDATE cases SET entity = 'CORP\\Bob' WHERE id = ?", [case["id"]]),
        ("UPDATE logs SET source_user = 'CORP\\Bob'", []),
        _legacy_twin(case["id"], "bob@corp.example.test"),
        ("UPDATE reports SET edits = ? WHERE id = ?",
         [f'{{"splits": {{"{twin}": "{twin}"}}, "placement": {{"split:{twin}": "word"}}}}', rid]),
    ])
    with _app(path, web, clock) as c:
        [merged] = cases_of(c)
        assert merged["id"] == case["id"]
        assert merged["entity"] == "corp\\bob"
        assert merged["status"] == "investigating"
        assert merged["log_count"] == 2
        assert [e["note"] for e in detail(c, merged["id"])["events"] if e["note"]] == ["checking"]
        assert c.get(f"/api/reports/{rid}").json()["edits"] == {
            "splits": {case["id"]: case["id"]}, "placement": {f"split:{case['id']}": "word"}}


def test_ai_runs_of_a_merged_case_move_to_the_kept_case(tmp_path, web, clock):
    from conftest import FakeModel, proposal, wait_for_run
    path, model = tmp_path / "old.duckdb", FakeModel()
    app = create_app(db_path=path, clock=clock, llm_factory=model,
                     http_factory=lambda _verify: httpx.Client(transport=httpx.MockTransport(web)))
    with TestClient(app) as c:
        upload(c, to_csv(malware_dns(user="corp\\bob", n=2)))
        [case] = cases_of(c)
        c.put("/api/settings/ai", json={"base_url": "https://gateway.test", "token": "tok",
                                        "models": [{"name": "model-a", "input": 1, "output": 1}]})
        model.script = [proposal()]
        run = wait_for_run(c, c.post(f"/api/cases/{case['id']}/ai/runs", json={"model": "model-a"}).json()["id"])
        assert run["status"] == "done", run
    twin = f"CASE-9{case['id'][-5:]}"
    _as_before_normalisation(path, [
        ("UPDATE cases SET entity = 'CORP\\Bob' WHERE id = ?", [case["id"]]),
        ("UPDATE logs SET source_user = 'CORP\\Bob'", []),
        _legacy_twin(case["id"], "bob@corp.example.test"),
        ("UPDATE ai_runs SET case_id = ?", [twin]),  # the run was made on the case under the old spelling
    ])
    with _app(path, web, clock) as c:
        [merged] = cases_of(c)
        assert merged["id"] == case["id"]
        assert [r["id"] for r in c.get(f"/api/cases/{merged['id']}/ai/runs").json()] == [run["id"]]
        assert c.get(f"/api/ai/runs/{run['id']}").json()["case_id"] == merged["id"]


def test_merged_verdict_does_not_count_the_other_cases_logs_as_new(tmp_path, web, clock):
    path = tmp_path / "old.duckdb"
    with _app(path, web, clock) as c:
        upload(c, to_csv(malware_dns(user="corp\\bob", n=3)))
        [case] = cases_of(c)
    _as_before_normalisation(path, [
        ("UPDATE logs SET source_user = 'CORP\\Bob' WHERE time_generated LIKE '%10:02%'", []),
        _legacy_twin(case["id"], "CORP\\Bob", status="false_positive"),
        ("UPDATE cases SET log_count = 2 WHERE id = ?", [case["id"]]),
    ])
    with _app(path, web, clock) as c:
        [merged] = cases_of(c)
        assert merged["status"] == "false_positive"
        assert merged["log_count"] == 3
        assert merged["new_since_verdict"] == 0
        assert merged["recurring"] is False


def test_old_case_of_an_ip_port_user_moves_to_its_source_address(tmp_path, web, clock):
    path = tmp_path / "old.duckdb"
    with _app(path, web, clock) as c:
        upload(c, to_csv(malware_dns(user="", n=2)))
        [case] = cases_of(c)
        c.post(f"/api/cases/{case['id']}/status", json={"status": "investigating", "note": "who is this"})
    _as_before_normalisation(path, [
        ("UPDATE logs SET source_user = '198.51.100.5:51234'", []),
        ("UPDATE cases SET entity = '198.51.100.5:51234' WHERE id = ?", [case["id"]]),
    ])
    with _app(path, web, clock) as c:
        [moved] = cases_of(c)
        assert (moved["id"], moved["entity"], moved["status"]) == (case["id"], "10.1.0.20", "investigating")


# ---- Domains and IOCs --------------------------------------------------------------------

def test_subdomains_of_one_site_are_one_domain_ioc(client):
    hosts = [f"n{i}.tunnel-net.test" for i in range(5)] + ["vpn-one.test"]
    upload(client, to_csv(proxy_domains(hosts=hosts)))
    [case] = cases_of(client)
    d = detail(client, case["id"])
    domains = {i["value"]: i for i in d["iocs"] if i["type"] == "domain"}
    assert set(domains) == {"tunnel-net.test", "vpn-one.test"}
    assert domains["tunnel-net.test"]["subdomains"] == 5
    assert domains["tunnel-net.test"]["logs"] == 5
    assert d["domains"] == {"distinct": 6, "base_distinct": 2,
                            "top": [{"domain": "tunnel-net.test", "hosts": 5, "logs": 5},
                                    {"domain": "vpn-one.test", "hosts": 1, "logs": 1}]}


def test_public_suffixes_are_respected(client):
    hosts = ["a.shop.example.co.uk", "b.shop.example.co.uk", "c.other.co.uk"]
    upload(client, to_csv(proxy_domains(hosts=hosts)))
    [case] = cases_of(client)
    values = sorted(i["value"] for i in detail(client, case["id"])["iocs"] if i["type"] == "domain")
    assert values == ["c.other.co.uk", "example.co.uk"]


def test_iocs_come_from_every_log_not_only_the_newest(client):
    old = [Event(time=f"2026-11-01 0{i}:00:00 UTC", category="dns-proxy", threat="Proxy:generic",
                 user="corp\\carol", action="sinkhole", file_name=f"old-{i}.test") for i in range(3)]
    new = proxy_domains(hosts=["busy.test"], n_each=250)
    upload(client, to_csv(old + new))
    [case] = cases_of(client)
    d = detail(client, case["id"])
    assert len(d["evidence"]) == 200
    values = {i["value"] for i in d["iocs"]}
    assert {"old-0.test", "old-1.test", "old-2.test", "busy.test"} <= values
    assert d["domains"]["distinct"] == 4


def test_related_cases_match_subdomains_of_a_base_domain_ioc(client):
    upload(client, to_csv(proxy_domains(hosts=["a.tunnel-net.test", "b.tunnel-net.test"])
                          + [replace(e, user="corp\\dan", file_name="c.tunnel-net.test", threat="generic:tunnel",
                                     category="dns-malware") for e in malware_dns(n=1)]))
    proxy = next(c for c in cases_of(client) if c["category"] == "dns-proxy")
    related = detail(client, proxy["id"])["related"]
    assert [r["entity"] for r in related] == ["corp\\dan"]
    assert related[0]["shared"] == ["tunnel-net.test"]


def test_threat_cases_keep_each_queried_host(client):
    """A C2 host on an otherwise clean site is the indicator: it is not folded into the site."""
    events = [replace(e, file_name=h) for e, h in zip(malware_dns(n=2), ["c2.shop-site.test", "www.shop-site.test"])]
    upload(client, to_csv(events))
    [case] = cases_of(client)
    values = sorted(i["value"] for i in detail(client, case["id"])["iocs"] if i["type"] == "domain")
    assert values == ["c2.shop-site.test", "www.shop-site.test"]


def test_internal_hosts_are_not_folded_into_a_public_base_domain(client):
    client.put("/api/settings/enrichment", json={"internal_suffixes": ["corp.example.test"]})
    upload(client, to_csv(proxy_domains(hosts=["dc1.corp.example.test", "fs.corp.example.test", "a.vpn.test",
                                               "b.vpn.test"])))
    [case] = cases_of(client)
    iocs = {i["value"]: i for i in detail(client, case["id"])["iocs"] if i["type"] == "domain"}
    assert set(iocs) == {"dc1.corp.example.test", "fs.corp.example.test", "vpn.test"}
    assert not iocs["dc1.corp.example.test"]["shareable"]


def test_host_spellings_count_once(client):
    upload(client, to_csv(proxy_domains(hosts=["Evil.test", "evil.test."])))
    [case] = cases_of(client)
    d = detail(client, case["id"])
    assert d["domains"]["distinct"] == 1
    assert [(i["value"], i.get("subdomains")) for i in d["iocs"]] == [("evil.test", None)]


# ---- Queue search ------------------------------------------------------------------------

def test_queue_search_finds_cases_by_queried_domain(client):
    upload(client, to_csv(proxy_domains(hosts=["rare-host.tunnel-net.test"]) + malware_dns(user="corp\\bob")))
    groups = client.get("/api/queue", params={"tenant": "tenant-a", "q": "rare-host"}).json()
    assert [g["entity"] for g in groups] == ["corp\\carol"]


def test_queue_search_finds_cases_by_source_address(client):
    upload(client, to_csv(proxy_domains(hosts=["x.test"], src="10.9.9.9") + malware_dns(user="corp\\bob")))
    groups = client.get("/api/queue", params={"tenant": "tenant-a", "q": "10.9.9.9"}).json()
    assert [g["entity"] for g in groups] == ["corp\\carol"]


def test_queue_search_treats_underscore_literally(client):
    upload(client, to_csv(proxy_domains(hosts=["svc-db.test"])))
    groups = client.get("/api/queue", params={"tenant": "tenant-a", "q": "svc_db"}).json()
    assert groups == []


# ---- Traffic flow ------------------------------------------------------------------------

def _flow_links(flow):
    names = [f"{n['column']}:{n['name']}" for n in flow["nodes"]]
    return {(names[l["source"]], names[l["target"]]): l["value"] for l in flow["links"]}


def test_outbound_flow_goes_from_location_and_host_through_app_and_action_to_sites(client):
    events = proxy_domains(hosts=["a.tunnel-net.test", "b.tunnel-net.test", "vpn-one.test"])
    events[2] = replace(events[2], action="alert", rule="Allow DNS", location="Branch-North:Region-A")
    upload(client, to_csv(events))
    [case] = cases_of(client)
    flow = detail(client, case["id"])["flow"]
    assert flow["columns"] == ["Location", "Source", "Application", "Action", "Destination"]
    assert flow["total"] == 3
    assert _flow_links(flow) == {
        ("0:Test Region", "1:10.1.0.30"): 2, ("0:Branch-North:Region-A", "1:10.1.0.30"): 1,
        ("1:10.1.0.30", "2:dns-base"): 3,
        ("2:dns-base", "3:sinkhole"): 2, ("2:dns-base", "3:alert"): 1,
        ("3:sinkhole", "4:tunnel-net.test"): 2, ("3:alert", "4:vpn-one.test"): 1,
    }
    kinds = {n["name"]: n.get("kind") for n in flow["nodes"] if n["column"] == 3}
    assert kinds == {"sinkhole": "sinkhole", "alert": "allowed"}
    # the matched rule is not on the path, but listed for the default-rule hint
    assert flow["rules"] == [{"name": "intrazone-default", "logs": 2}, {"name": "Allow DNS", "logs": 1}]


def test_inbound_flow_starts_at_attacker_countries_and_ends_at_the_target_and_its_site(client):
    events = [replace(e, src_country=c, location=site) for e, c, site in zip(
        inbound_blocked(n=4), ["Country X", "Country X", "Country Y", None],
        ["Site-A:Region-A", "Site-A:Region-A", "Site-B:Region-A", "Site-A:Region-A"])]
    upload(client, to_csv(events))
    [case] = cases_of(client)
    flow = detail(client, case["id"])["flow"]
    links = _flow_links(flow)
    assert links[("3:drop", "4:192.0.2.10:80")] == 4
    assert {k for k in links if k[0].startswith("0:")} == {
        ("0:Country X", "1:203.0.113.1"), ("0:Country X", "1:203.0.113.2"),
        ("0:Country Y", "1:203.0.113.3"), ("0:(unknown)", "1:203.0.113.4")}
    [target] = [n for n in flow["nodes"] if n["column"] == 4]
    assert target["locations"] == ["Site-A:Region-A", "Site-B:Region-A"]


def test_flow_folds_the_long_tail_into_other(client):
    upload(client, to_csv(proxy_domains(hosts=[f"site{i:02d}.test" for i in range(14)])))
    [case] = cases_of(client)
    d = detail(client, case["id"])
    dests = [n["name"] for n in d["flow"]["nodes"] if n["column"] == 4]
    assert len(dests) == 11
    assert "4 other destinations" in dests
    # evidence rows carry their place in the flow so the table can be filtered by a node
    assert {e["flow"][4] for e in d["evidence"]} == set(dests)


def test_flow_destinations_point_at_their_ioc(client):
    upload(client, to_csv(proxy_domains(hosts=["x.evil-site.test", "a.multi.test", "b.multi.test"])))
    [case] = cases_of(client)
    dests = {n["name"]: n.get("ioc") for n in detail(client, case["id"])["flow"]["nodes"] if n["column"] == 4}
    # a site with one host is listed as the host; a site with several is the site itself
    assert dests == {"evil-site.test": {"type": "domain", "value": "x.evil-site.test"},
                     "multi.test": {"type": "domain", "value": "multi.test"}}
