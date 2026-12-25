"""Findings: the P1/P2 cases of a report month grouped by cause, reviewed before the export (#83)."""
from dataclasses import replace

from conftest import upload, wait_for_enrichment
from fakelog import (at_location, high_allowed, inbound_blocked, in_month, malware_dns, parked_noise,
                     proxy_noise, to_csv)


def lookups(domain, user, n=2, day=4, action="sinkhole", category="dns-malware"):
    return [replace(e, threat=f"generic:{domain}", file_name=domain, action=action, category=category)
            for e in malware_dns(user=user, n=n, day=day)]


def draft(client, month="2026-11", **extra):
    r = client.post("/api/reports", json={"tenant": "tenant-a", "month": month, **extra})
    assert r.status_code == 201, r.text
    return r.json()


def load(client, events):
    upload(client, to_csv(events))
    wait_for_enrichment(client)


def review(client, rid):
    r = client.get(f"/api/reports/{rid}/findings")
    assert r.status_code == 200, r.text
    return r.json()


def edit(client, rid, **edits):
    r = client.put(f"/api/reports/{rid}", json={"edits": edits})
    assert r.status_code == 200, r.text


def close(client, status="tp_resolved", note=None, **match):
    ids = [c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()
           if all(c[k] == v for k, v in match.items())]
    assert ids
    client.post("/api/cases/status", json={"ids": ids, "status": status, "note": note})
    return ids


def by_kind(result, kind):
    return [f for f in result["findings"] if f["kind"] == kind]


USERS = [f"corp\\user{i}" for i in range(6)]
SHARED = [e for u in USERS for e in lookups("shared-cdn.test", u)]
BAD_DEVICE = [e for d in ("one-bad.test", "two-bad.test", "www.three-bad.test") for e in lookups(d, "corp\\bob")]


def test_every_p1_and_p2_case_is_in_exactly_one_finding(client):
    load(client, SHARED + BAD_DEVICE + high_allowed() + proxy_noise() + inbound_blocked() + parked_noise())
    result = review(client, draft(client)["id"])
    wanted = {c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json() if c["tier"] != "P3"}
    grouped = [i for f in result["findings"] for i in f["case_ids"]]
    assert len(grouped) == len(set(grouped)) and wanted <= set(grouped)
    assert result["coverage"]["cases"] == len(wanted)


def test_many_users_of_one_domain_are_one_finding_with_one_action(client):
    load(client, SHARED)
    close(client, category="dns-malware")
    [f] = review(client, draft(client)["id"])["findings"]
    assert (f["kind"], len(f["case_ids"]), f["users"], f["logs"]) == ("domain", 6, 6, 12)
    assert "shared-cdn.test" in f["title"] and "6 users" in f["title"]
    assert len(f["actions"]) == 1 and "shared-cdn.test" in f["actions"][0]["text"]
    assert f["placement"] == "word" and f["state"] == "action"


def test_hosts_of_one_site_are_one_domain_finding(client):
    load(client, lookups("evil.test", "corp\\bob") + lookups("www.evil.test", "corp\\carol"))
    assert [f["kind"] for f in review(client, draft(client)["id"])["findings"]] == ["domain"]


def test_one_user_with_three_bad_domains_is_one_finding_about_the_device(client):
    load(client, BAD_DEVICE + lookups("one-bad.test", "corp\\carol"))
    close(client, category="dns-malware")
    result = review(client, draft(client)["id"])
    [f] = by_kind(result, "user")
    assert len(f["case_ids"]) == 3 and "corp\\bob" not in f["title"]
    assert "corp\\bob" in f["actions"][0]["text"]                # the customer must act on this user
    [other] = [x for x in result["findings"] if x is not f]
    assert len(other["case_ids"]) == 1


def test_a_policy_gap_groups_its_cases_and_brings_its_own_action(client):
    load(client, proxy_noise() + proxy_noise(user="corp\\dan") + high_allowed())
    result = review(client, draft(client)["id"])
    gaps = {f["gap"]: f for f in by_kind(result, "gap")}
    assert set(gaps) == {"G1", "G2"}
    assert len(gaps["G2"]["case_ids"]) == 2 and gaps["G2"]["state"] == "policy"
    assert result["findings"][0]["gap"] == "G1"                   # High/Critical let through comes first


def test_a_gap_about_cases_of_another_finding_adds_its_action_there(client):
    let_through = [replace(e, action="alert") for e in lookups("shared-cdn.test", "corp\\zed", n=1)]
    load(client, at_location(SHARED, "Region A") + at_location(let_through, "Region B"))
    close(client, category="dns-malware")
    [f] = review(client, draft(client)["id"])["findings"]
    assert f["kind"] == "domain" and f["allowed"] == 1
    policy = [a for a in f["actions"] if a["gaps"]]
    assert len(policy) == 1 and policy[0]["gaps"] == ["G6", "G7"]  # one change, not two


def test_a_gap_taken_out_of_the_report_gives_no_finding(client):
    load(client, proxy_noise() + high_allowed())
    rid = draft(client)["id"]
    client.put(f"/api/reports/{rid}", json={"gap_ids": ["G1"]})
    result = review(client, rid)
    assert [f["gap"] for f in by_kind(result, "gap")] == ["G1"]
    assert sum(len(f["case_ids"]) for f in result["findings"]) == 2  # the proxy case is still reported


def test_outbound_events_let_through_are_a_finding_of_their_own(client):
    leak = [replace(e, severity="Medium", category="info-leak", threat="Private IP in header", user=u)
            for u in ("corp\\dave", "corp\\erin") for e in high_allowed()]
    load(client, leak)
    [f] = review(client, draft(client)["id"])["findings"]
    assert (f["kind"], f["allowed"], f["state"], f["placement"]) == ("outbound", 4, "review", "word")


def test_cases_without_a_verdict_are_under_review_and_ask_nothing_of_the_customer(client):
    load(client, SHARED)
    [f] = review(client, draft(client)["id"])["findings"]
    assert f["state"] == "review" and f["actions"] == [] and f["open_cases"] == 6


def test_stopped_and_closed_goes_to_excel_only(client):
    load(client, lookups("lookalike.test", "corp\\bob"))
    close(client, category="dns-malware")
    [f] = review(client, draft(client)["id"])["findings"]
    assert (f["state"], f["placement"], f["actions"]) == ("closed", "excel", [])


def test_confirmed_threat_let_through_asks_for_a_block(client):
    load(client, lookups("bad-host.test", "corp\\bob", action="alert"))
    close(client, category="dns-malware")
    [f] = review(client, draft(client)["id"])["findings"]
    assert "Block" in f["actions"][0]["text"] and "bad-host.test" in f["actions"][0]["text"]
    assert f["placement"] == "word"


def test_false_positive_and_benign_cases_are_left_out(client):
    load(client, lookups("a.test", "corp\\bob") + lookups("b.test", "corp\\carol"))
    close(client, status="false_positive", entity="corp\\bob")
    close(client, status="benign", entity="corp\\carol")
    assert review(client, draft(client)["id"])["findings"] == []


def test_edits_change_text_and_placement_and_survive_a_reload(client):
    load(client, SHARED)
    close(client, category="dns-malware")
    rid = draft(client)["id"]
    key = review(client, rid)["findings"][0]["key"]
    edit(client, rid, texts={key: {"title": "A shared page", "action": "Replace the CDN."}}, placement={key: "excel"})
    [f] = review(client, rid)["findings"]
    assert (f["title"], f["placement"]) == ("A shared page", "excel")
    assert [a["text"] for a in f["actions"]] == ["Replace the CDN."]
    edit(client, rid, texts={key: {"action": ""}})
    [f] = review(client, rid)["findings"]
    assert f["actions"] == [] and f["state"] == "closed"


def test_findings_can_be_merged_and_cases_split_off(client):
    load(client, SHARED + BAD_DEVICE)
    rid = draft(client)["id"]
    before = {f["kind"]: f for f in review(client, rid)["findings"]}
    edit(client, rid, merged={before["user"]["key"]: before["domain"]["key"]})
    [f] = review(client, rid)["findings"]
    assert f["key"] == before["domain"]["key"] and len(f["case_ids"]) == 9
    out = before["domain"]["case_ids"][:2]
    edit(client, rid, splits={i: out[0] for i in out})
    result = review(client, rid)
    assert sorted(len(f["case_ids"]) for f in result["findings"]) == [2, 3, 4]


def test_a_merged_finding_names_everything_it_now_covers(client):
    other = [e for i in range(2) for e in lookups("other-cdn.test", f"corp\\second{i}")]
    second_device = [e for d in ("four-bad.test", "five-bad.test", "six-bad.test") for e in lookups(d, "corp\\zoe")]
    load(client, SHARED + other + BAD_DEVICE + second_device)
    close(client)
    rid = draft(client)["id"]
    kinds = {}
    for x in review(client, rid)["findings"]:
        kinds.setdefault(x["kind"], []).append(x["key"])
    edit(client, rid, merged={keys[1]: keys[0] for keys in kinds.values()})
    found = {x["kind"]: x for x in review(client, rid)["findings"]}
    assert "other-cdn.test" in found["domain"]["title"] and "other-cdn.test" in found["domain"]["actions"][0]["text"]
    assert found["user"]["title"].startswith("2 users ")
    assert "corp\\zoe" in found["user"]["actions"][0]["text"]


def test_bad_edits_are_refused(client):
    load(client, SHARED)
    rid = draft(client)["id"]
    for bad in ({"placement": {"x": "nowhere"}}, {"unknown": {}}, {"texts": {"x": {"colour": "red"}}}):
        assert client.put(f"/api/reports/{rid}", json={"edits": bad}).status_code == 422, bad


def test_a_merge_loop_does_not_lose_cases(client):
    load(client, SHARED + BAD_DEVICE)
    rid = draft(client)["id"]
    a, b = [f["key"] for f in review(client, rid)["findings"]]
    edit(client, rid, merged={a: b, b: a})
    assert sum(len(f["case_ids"]) for f in review(client, rid)["findings"]) == 9


def test_warnings_before_export(client):
    load(client, SHARED + lookups("open.test", "corp\\zoe"))
    ids = close(client, note="Sinkholed. No further action required.", threat="generic:shared-cdn.test")
    result = review(client, draft(client)["id"])
    warnings = {w["kind"]: w for w in result["warnings"]}
    assert set(warnings) == {"contradiction", "no_verdict", "partial_month"}
    assert sorted(warnings["contradiction"]["case_ids"]) == sorted(ids)
    assert len(warnings["no_verdict"]["case_ids"]) == 1
    assert "2026-11-04" in warnings["partial_month"]["text"]


def test_only_logs_of_the_report_month_and_location_count(client):
    load(client, at_location(SHARED, "Region A") + at_location(BAD_DEVICE, "Region B")
         + in_month(lookups("shared-cdn.test", USERS[0], n=5), "2026-10"))
    [f] = review(client, draft(client, location="Region A")["id"])["findings"]
    assert (f["kind"], f["logs"]) == ("domain", 12)


def test_unknown_report(client):
    assert client.get("/api/reports/999/findings").status_code == 404




# ---- High/Critical threats in P3 cases (#85) ---------------------------------------------------------

def one_off(severity="Critical", dst="198.51.100.77", threat="Router Remote Code Execution", **kw):
    """A blocked attack from the internet seen once on its target: P3 whatever its severity."""
    return [replace(inbound_blocked()[0], severity=severity, dst=dst, threat=threat, **kw)]


def test_high_and_critical_threats_in_p3_cases_are_in_a_finding(client):
    load(client, one_off() + one_off("Medium", "198.51.100.78") + parked_noise())
    cases = client.get("/api/cases", params={"tenant": "tenant-a"}).json()
    assert {c["tier"] for c in cases} == {"P3"}
    result = review(client, draft(client)["id"])
    [f] = result["findings"]
    assert [c["entity"] for c in f["cases"]] == ["Internet → 198.51.100.77"]
    assert (f["priority"], f["high"], f["high_allowed"]) == ("P3", 1, 0)
    assert "1 was High or Critical: Router Remote Code Execution." in f["what"]
    assert result["coverage"] == {"cases": 0, "high_p3": 1, "findings": 1}


def test_a_stopped_p3_case_is_not_under_review(client):
    load(client, one_off())
    result = review(client, draft(client)["id"])
    [f] = result["findings"]
    assert (f["state"], f["open_cases"]) == ("closed", 0)
    assert "no_verdict" not in {w["kind"] for w in result["warnings"]}


def test_a_stopped_high_threat_from_inside_is_reported_by_category(client):
    load(client, [replace(high_allowed()[0], action="reset-both", category="sql-injection", threat="SQL Injection")])
    [f] = review(client, draft(client)["id"])["findings"]
    assert (f["key"], f["priority"], f["high"]) == ("category:sql-injection", "P3", 1)


def test_a_finding_names_every_domain_in_its_text_and_action(client):
    domains = [f"bad-{i}.test" for i in range(5)]
    load(client, [e for i, d in enumerate(domains) for u in (USERS[i], USERS[i + 1]) for e in lookups(d, u)])
    close(client, category="dns-malware")
    found = review(client, rid := draft(client)["id"])["findings"]
    if len(found) > 1:  # the analyst joins what has one cause
        edit(client, rid, merged={f["key"]: found[0]["key"] for f in found[1:]})
        found = review(client, rid)["findings"]
    [f] = found
    assert f["title"] == "6 users looked up 5 malicious domains"
    for text in (f["what"], f["actions"][0]["text"], f["actions"][0]["done"]):
        assert all(d in text for d in domains) and "more" not in text.replace("any more", ""), text


def test_a_very_long_list_says_where_the_rest_is(client):
    load(client, [e for i in range(21) for e in lookups(f"bad-{i:02d}.test", "corp\\bob", n=1)])
    [f] = review(client, draft(client)["id"])["findings"]
    assert "bad-00.test, bad-01.test, bad-02.test and 18 more (full list: Excel, sheet Cases)" in f["what"]


def test_an_outbound_finding_names_every_kind_of_event(client):
    kinds = ("info-leak", "code-execution", "protocol-anomaly", "brute-force", "overflow")
    load(client, [replace(e, category=k, threat=f"Threat {k}", severity="Medium")
                  for k in kinds for e in high_allowed()])
    [f] = by_kind(review(client, draft(client)["id"]), "outbound")
    listed = f["what"].split(": ", 1)[1].split(".")[0]
    assert len(listed.replace(" and ", ", ").split(", ")) == len(kinds), f["what"]


def shared(domain, n, first=0):
    return [e for i in range(first, first + n) for e in lookups(domain, f"corp\\p{i}")]


def test_domains_of_a_few_users_share_one_finding_and_action(client):
    load(client, shared("big.test", 5) + shared("small-a.test", 2, 10) + shared("small-b.test", 2, 20))
    close(client, category="dns-malware")
    rid = draft(client)["id"]
    big, few = review(client, rid)["findings"]
    assert big["title"] == "5 users looked up big.test" and few["title"] == "4 users looked up small-a.test and small-b.test"
    assert len(few["actions"]) == 1 and "small-a.test and small-b.test" in few["actions"][0]["text"]
    assert "So many users" not in few["what"] + few["meaning"]
    edit(client, rid, merged={"domain:small-a.test": "domain:big.test"})          # the analyst's own merge wins
    titles = [f["title"] for f in review(client, rid)["findings"]]
    assert titles == ["7 users looked up big.test and small-a.test", "2 users looked up small-b.test"]


def test_what_was_let_through_is_explained_before_what_was_stopped(client):
    inbound = [replace(e, action="alert", severity="Medium") for e in inbound_blocked()]
    load(client, [e for i in range(8) for e in shared(f"big-{i}.test", 5, 10 * i)] + inbound)
    close(client, category="dns-malware")
    result = review(client, draft(client)["id"])["findings"]
    word = [f for f in result if f["placement"] == "word"]
    assert len(word) == 7 and "G3" in [f["gap"] for f in word]


def test_a_few_events_let_through_are_not_a_difference_between_locations(client):
    stray = [replace(e, action="alert") for e in lookups("shared-cdn.test", USERS[0], n=1, day=9)]
    load(client, at_location(shared("shared-cdn.test", 5) + SHARED + stray, "Region A")
         + at_location(lookups("shared-cdn.test", "corp\\zed"), "Region B"))
    [f] = review(client, draft(client)["id"])["findings"]
    assert f["allowed"] == 1 and f["actions"] == []


def test_the_inbound_action_names_only_rules_that_let_medium_through(client):
    [scan] = inbound_blocked(n=1)
    load(client, [replace(scan, action="alert", severity="Medium", rule="Web Rule", session="1"),
                  replace(scan, action="alert", severity="Informational", rule="Other Rule", session="2")])
    [f] = review(client, draft(client)["id"])["findings"]
    assert "Rules: Web Rule." in f["actions"][0]["text"]


def test_icloud_private_relay_is_told_apart_from_vpn_use(client):
    relay = [replace(e, threat="Proxy:mask.icloud.com", file_name="mask.icloud.com") for e in proxy_noise(n=3)]
    relay += [replace(relay[0], threat="Proxy:mask.apple-dns.net", file_name="mask.apple-dns.net", session="r1")]
    load(client, proxy_noise(user="corp\\dan", n=2) + relay)
    [f] = review(client, draft(client)["id"])["findings"]
    assert "looked up proxy or VPN services" in f["title"]
    assert "4 of the lookups are for Apple iCloud Private Relay" in f["what"]


def test_domains_are_named_per_category(client):
    phish = [e for u in USERS[:2] for e in lookups("phish.test", u, category="dns-phishing")]
    load(client, phish + [e for u in USERS[2:4] for e in lookups("mal.test", u)])
    [f] = review(client, draft(client)["id"])["findings"]
    assert "Prisma Access lists mal.test as malware and phish.test as phishing." in f["what"]


def test_lookups_that_stopped_a_week_before_the_newest_log_ask_to_confirm_the_cause(client):
    def action(newest_day):
        load(client, SHARED + lookups("late.test", "corp\\zed", day=newest_day))    # SHARED is last seen on day 4
        close(client)
        [f] = [f for f in review(client, draft(client)["id"])["findings"] if "shared-cdn.test" in f["title"]]
        return f["actions"][0]
    assert action(10)["done"] == "No new lookups of shared-cdn.test for 7 days."
    late = action(11)
    assert "The last lookup was on 2026-11-04, so first check whether the cause is still there." in late["text"]
    assert late["done"] == "The cause is removed, or confirmed to be gone."


def test_the_proxy_action_does_not_name_the_rule_that_logged_the_lookups(client):
    load(client, proxy_noise(user="corp\\dan", n=2))
    [f] = review(client, draft(client)["id"])["findings"]
    assert f["actions"][0]["gaps"] == ["G2"] and "Rules:" not in f["actions"][0]["text"]
