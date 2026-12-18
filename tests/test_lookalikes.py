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
        "id": bob, "status": "false_positive", "note": "Known-good CDN, ticket SEC-1",
        "shared": ["evil-cdn.test", "same threat"]}}]
    assert client.get(f"/api/cases/{amy}").json()["lookalike"]["id"] == bob


def test_one_shared_signal_is_not_enough(client):
    other_domain = [replace(e, file_name="elsewhere.test") for e in malware_dns(user="corp\\amy")]
    upload(client, to_csv(malware_dns(user="corp\\bob") + other_domain))
    ids = case_ids(client)
    close(client, ids["corp\\bob"])
    assert lookalikes(client) == []
    assert client.get(f"/api/cases/{ids['corp\\amy']}").json()["lookalike"] is None


def test_only_open_cases_like_not_a_threat_verdicts(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + malware_dns(user="corp\\amy", n=1)
                          + malware_dns(user="corp\\cy", n=1)))
    ids = case_ids(client)
    close(client, ids["corp\\bob"], status="tp_resolved", note="Reimaged")   # a real threat: never a template
    assert lookalikes(client) == []
    close(client, ids["corp\\bob"], status="benign", note="Security team test")
    close(client, ids["corp\\cy"])                                           # closed cases are not suggested
    assert [x["case_id"] for x in lookalikes(client)] == [ids["corp\\amy"]]


def test_queue_can_show_only_lookalikes(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + malware_dns(user="corp\\amy", n=1)))
    ids = case_ids(client)
    close(client, ids["corp\\bob"])
    groups = client.get("/api/queue", params={"tenant": "tenant-a", "status": "open", "lookalike": "true"}).json()
    assert [c["id"] for g in groups for c in g["cases"]] == [ids["corp\\amy"]]
    assert groups[0]["cases"][0]["lookalike"]["id"] == ids["corp\\bob"]
