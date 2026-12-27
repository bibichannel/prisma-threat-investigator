"""Open cases that look like a case already closed as false positive or benign (shared signals), so the same
verdict can be applied in one click instead of investigating again."""
from dataclasses import replace

from conftest import upload
from fakelog import malware_dns, to_csv


def case_ids(client):
    return {c["entity"]: c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}


def close(client, case_id, status="false_positive", note="Known-good CDN, ticket SEC-1"):
    assert client.post(f"/api/cases/{case_id}/status", json={"status": status, "note": note}).status_code == 200


def lookalikes(client):
    r = client.get("/api/lookalikes", params={"tenant": "tenant-a"})
    assert r.status_code == 200, r.text
    return r.json()


def test_new_case_sharing_signals_with_a_false_positive_is_suggested(client):
    upload(client, to_csv(malware_dns(user="corp\\bob")))
    bob = case_ids(client)["corp\\bob"]
    close(client, bob)
    upload(client, to_csv(malware_dns(user="corp\\amy", day=20)))          # next month's import
    amy = case_ids(client)["corp\\amy"]
    assert lookalikes(client) == [{"case_id": amy, "like": {
        "id": bob, "status": "false_positive", "kind": "not_a_threat", "note": "Known-good CDN, ticket SEC-1",
        "shared": ["evil-cdn.test", "same threat"], "via": None,
        "close_note": f"Same as {bob}, shares evil-cdn.test, same threat. This case: 3 logs (sinkhole). "
                      "Reason: Known-good CDN, ticket SEC-1"}}]
    assert client.get(f"/api/cases/{amy}").json()["lookalike"]["id"] == bob


def test_one_shared_signal_is_not_enough(client):
    other_domain = [replace(e, file_name="elsewhere.test") for e in malware_dns(user="corp\\amy")]
    upload(client, to_csv(malware_dns(user="corp\\bob") + other_domain))
    ids = case_ids(client)
    close(client, ids["corp\\bob"])
    assert lookalikes(client) == []
    assert client.get(f"/api/cases/{ids['corp\\amy']}").json()["lookalike"] is None


def test_only_open_cases_are_suggested_and_risk_accepted_is_not_a_template(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + malware_dns(user="corp\\amy", n=1)
                          + malware_dns(user="corp\\cy", n=1)))
    ids = case_ids(client)
    close(client, ids["corp\\bob"], status="risk_accepted", note="Owner accepted for this host only")
    assert lookalikes(client) == []
    close(client, ids["corp\\bob"], status="benign", note="Security team test")
    close(client, ids["corp\\cy"])                                           # closed cases are not suggested
    assert [x["case_id"] for x in lookalikes(client)] == [ids["corp\\amy"]]


def test_queue_can_show_only_lookalikes(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + malware_dns(user="corp\\amy", n=1)))
    ids = case_ids(client)
    close(client, ids["corp\\bob"])
    groups = client.get("/api/queue", params={"tenant": "tenant-a", "status": "open", "lookalike": "not_a_threat"}).json()
    assert [c["id"] for g in groups for c in g["cases"]] == [ids["corp\\amy"]]
    assert groups[0]["cases"][0]["lookalike"]["id"] == ids["corp\\bob"]


def test_case_like_a_confirmed_threat_is_flagged_and_raised_to_p1(client):
    from fakelog import parked_noise

    def parked(user, n, when="2026-11-07"):                       # P3 cases sharing the threat and the domain
        return [replace(e, file_name="parked-site.test", time=e.time.replace("2026-11-07", when))
                for e in parked_noise(user=user, n=n)]
    upload(client, to_csv(parked("corp\\bob", 5) + parked("corp\\amy", 1)))
    ids = case_ids(client)
    bob, amy = ids["corp\\bob"], ids["corp\\amy"]
    assert client.get(f"/api/cases/{amy}").json()["tier"] == "P3"
    close(client, bob, status="tp_resolved", note="Adware removed")
    like = client.get(f"/api/cases/{amy}").json()
    assert like["lookalike"]["kind"] == "threat" and like["lookalike"]["id"] == bob
    assert like["tier"] == "P1" and like["reason"].startswith(f"looks like {bob}, a confirmed threat")
    upload(client, to_csv(parked("corp\\amy", 1, when="2026-11-09")))             # stays flagged after an import
    assert client.get(f"/api/cases/{amy}").json()["tier"] == "P1"
    close(client, bob, status="investigating")                                       # verdict withdrawn
    assert client.get(f"/api/cases/{amy}").json()["tier"] == "P3"
    groups = client.get("/api/queue", params={"tenant": "tenant-a", "lookalike": "threat"}).json()
    assert groups == []


def test_a_blocked_scan_like_a_confirmed_threat_keeps_its_tier(client):
    """One confirmed scan must not turn every other blocked scan of the same source into P1 (#96)."""
    from fakelog import inbound_blocked

    blocked, through = "Internet → 192.0.2.11", "Internet → 192.0.2.12"
    scan = inbound_blocked()
    upload(client, to_csv(scan + [replace(e, dst="192.0.2.11", session=None) for e in scan[:1]]
                          + [replace(e, dst="192.0.2.12", action="alert", severity="Low", session=None) for e in scan[:1]]))
    ids = case_ids(client)
    before = client.get(f"/api/cases/{ids[blocked]}").json()
    close(client, ids["Internet → 192.0.2.10"], status="tp_resolved", note="Scanner")
    after = client.get(f"/api/cases/{ids[blocked]}").json()
    assert after["lookalike"]["kind"] == "threat"                          # still shown, only not raised
    assert (after["tier"], after["reason"]) == (before["tier"], before["reason"]) and after["tier"] != "P1"
    let_through = client.get(f"/api/cases/{ids[through]}").json()
    assert let_through["tier"] == "P1" and "a confirmed threat" in let_through["reason"]


def test_a_case_closed_like_a_lookalike_is_not_quoted_and_the_original_is_preferred(client):
    upload(client, to_csv([e for u in ("bob", "amy", "cy") for e in malware_dns(user=f"corp\\{u}")]))
    ids = case_ids(client)
    close(client, ids["corp\\bob"])
    note = {x["case_id"]: x["like"]["close_note"] for x in lookalikes(client)}[ids["corp\\amy"]]
    close(client, ids["corp\\amy"], note=note)                               # the later verdict
    like = lookalikes(client)[0]["like"]
    assert like["id"] == ids["corp\\bob"] and "Reason: Known-good CDN" in like["close_note"]
    close(client, ids["corp\\bob"], status="risk_accepted", note="Only this host")
    like = lookalikes(client)[0]["like"]                                     # only the look-alike is left
    assert like["id"] == ids["corp\\amy"] and like["close_note"].count("Same as") == 1


def closed_like(client, case_id):
    """Close an open case the way the look-alike button does."""
    like = next(x["like"] for x in lookalikes(client) if x["case_id"] == case_id)
    close(client, case_id, status=like["status"], note=like["close_note"])
    return like


def three_alike(b_and_c, a_too=()):
    """Cases A (amy), B (bob) and C (cy) of one threat. B and C also share the domains `b_and_c`."""
    events = []
    for user, more in (("amy", a_too), ("bob", b_and_c), ("cy", b_and_c)):
        own = malware_dns(user=f"corp\\{user}")
        events += own + [replace(own[0], file_name=d) for d in more]
    return to_csv(events)


def test_a_third_case_refers_to_the_original_even_when_it_is_closer_to_the_second(client):
    upload(client, three_alike(["one.test", "two.test"]))
    ids = case_ids(client)
    a, b, c = (ids[f"corp\\{u}"] for u in ("amy", "bob", "cy"))
    close(client, a)
    assert closed_like(client, b)["id"] == a
    like = closed_like(client, c)                      # shares four signals with B, two with A
    assert like["id"] == a and like["note"] == "Known-good CDN, ticket SEC-1"
    assert like["shared"] == ["evil-cdn.test", "same threat"]
    assert like["via"] is None and like["close_note"].startswith(f"Same as {a}, shares evil-cdn.test, same threat. ")


def test_a_case_linked_only_through_a_lookalike_still_names_the_original(client):
    own = malware_dns(user="corp\\amy")
    other = [replace(e, threat="generic:other.test", file_name="other.test") for e in malware_dns(user="corp\\cy")]
    more = [replace(own[0], file_name="second.test"), replace(own[0], file_name="third.test")]
    link = [replace(e, user="corp\\bob") for e in own + more]                 # like amy, and like cy by two domains
    upload(client, to_csv(own + link + other + [replace(e, user="corp\\cy", threat="generic:other.test") for e in more]))
    ids = case_ids(client)
    a, b, c = (ids[f"corp\\{u}"] for u in ("amy", "bob", "cy"))
    close(client, a)
    assert [x["case_id"] for x in lookalikes(client)] == [b]
    closed_like(client, b)
    like = closed_like(client, c)
    assert (like["id"], like["via"], like["shared"]) == (a, b, ["second.test", "third.test"])
    assert f"Same as {a}, shares second.test, third.test with {b}, which was closed like it." in like["close_note"]
    assert like["close_note"].endswith("Reason: Known-good CDN, ticket SEC-1")


def test_chains_written_before_are_followed_and_a_later_comment_does_not_break_them(client):
    upload(client, three_alike(["one.test"]))
    ids = case_ids(client)
    a, b, c = (ids[f"corp\\{u}"] for u in ("amy", "bob", "cy"))
    close(client, a)
    close(client, b, note=f"Same as {a}: Known-good CDN, ticket SEC-1")       # the note as it used to be
    client.post(f"/api/cases/{b}/status", json={"note": "Told the user."})
    assert lookalikes(client)[0]["like"]["id"] == a


def test_the_original_is_not_named_once_its_verdict_differs(client):
    upload(client, three_alike(["one.test"]))
    ids = case_ids(client)
    a, b = ids["corp\\amy"], ids["corp\\bob"]
    close(client, a)
    closed_like(client, b)
    close(client, a, status="risk_accepted", note="Only this host")
    like = next(x["like"] for x in lookalikes(client) if x["case_id"] == ids["corp\\cy"])
    assert like["id"] == b and like["via"] is None
