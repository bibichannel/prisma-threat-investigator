"""Case status, notes and verdicts that carry over to later imports."""
from conftest import upload
from fakelog import high_allowed, malware_dns, to_csv


def first_case(client, **params):
    return client.get("/api/cases", params={"tenant": "tenant-a", **params}).json()[0]


def detail(client, case_id):
    return client.get(f"/api/cases/{case_id}").json()


def set_status(client, case_id, status=None, note=None):
    body = {k: v for k, v in {"status": status, "note": note}.items() if v is not None}
    return client.post(f"/api/cases/{case_id}/status", json=body)


def test_new_case_starts_as_new_without_history(client):
    upload(client, to_csv(malware_dns()))
    case = detail(client, first_case(client)["id"])
    assert case["status"] == "new"
    assert case["events"] == []


def test_status_change_with_note_is_recorded(client):
    upload(client, to_csv(malware_dns()))
    cid = first_case(client)["id"]
    assert set_status(client, cid, "investigating", "EDR scan started").status_code == 200
    case = detail(client, cid)
    assert case["status"] == "investigating"
    [ev] = case["events"]
    assert (ev["status"], ev["note"]) == ("investigating", "EDR scan started")
    assert ev["at"]


def test_note_without_status_keeps_status(client):
    upload(client, to_csv(malware_dns()))
    cid = first_case(client)["id"]
    set_status(client, cid, "investigating")
    set_status(client, cid, note="user confirmed browser extension")
    case = detail(client, cid)
    assert case["status"] == "investigating"
    assert [e["note"] for e in case["events"]] == [None, "user confirmed browser extension"]


def test_false_positive_drops_to_p3_and_stays_there_on_next_import(client):
    upload(client, to_csv(malware_dns(n=3, day=4)))
    cid = first_case(client)["id"]
    res = set_status(client, cid, "false_positive", "internal CDN, whitelisted")
    assert res.json()["tier"] == "P3"
    upload(client, to_csv(malware_dns(n=5, day=20)))
    case = detail(client, cid)
    assert (case["tier"], case["status"]) == ("P3", "false_positive")
    assert case["score"] <= 39
    assert case["new_since_verdict"] == 5
    assert "false positive" in case["reason"].lower()


def test_reopening_a_false_positive_restores_its_tier(client):
    upload(client, to_csv(malware_dns()))
    cid = first_case(client)["id"]
    set_status(client, cid, "false_positive")
    assert set_status(client, cid, "investigating").json()["tier"] == "P1"


def test_resolved_true_positive_that_comes_back_is_flagged_as_recurring(client):
    upload(client, to_csv(malware_dns(n=3, day=4)))
    cid = first_case(client)["id"]
    set_status(client, cid, "tp_resolved", "host reimaged")
    assert detail(client, cid)["recurring"] is False
    upload(client, to_csv(malware_dns(n=2, day=25)))
    case = detail(client, cid)
    assert case["recurring"] is True
    assert case["tier"] == "P1"
    assert case["new_since_verdict"] == 2


def test_reimporting_the_same_file_is_not_a_recurrence(client):
    content = to_csv(malware_dns(n=3, day=4))
    upload(client, content)
    cid = first_case(client)["id"]
    set_status(client, cid, "tp_resolved")
    upload(client, content)
    assert detail(client, cid)["recurring"] is False


def test_invalid_status_and_unknown_case(client):
    upload(client, to_csv(malware_dns()))
    cid = first_case(client)["id"]
    assert set_status(client, cid, "done-ish").status_code == 422
    assert set_status(client, "CASE-999999", "investigating").status_code == 404


def test_bulk_status_for_all_cases_of_one_user(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + high_allowed(user="corp\\bob")))
    ids = [c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()]
    res = client.post("/api/cases/status", json={"ids": ids, "status": "risk_accepted", "note": "lab machine"})
    assert res.json() == {"updated": 2}
    assert {detail(client, i)["status"] for i in ids} == {"risk_accepted"}


def test_queue_and_cases_filter_by_status(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + high_allowed(user="corp\\dave")))
    bob = next(c for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json() if c["entity"] == "corp\\bob")
    set_status(client, bob["id"], "false_positive")
    new_cases = client.get("/api/cases", params={"tenant": "tenant-a", "status": "new"}).json()
    assert [c["entity"] for c in new_cases] == ["corp\\dave"]
    groups = client.get("/api/queue", params={"tenant": "tenant-a", "status": "false_positive"}).json()
    assert [g["entity"] for g in groups] == ["corp\\bob"]


def test_database_from_step_1_is_upgraded(tmp_path):
    import duckdb
    from fastapi.testclient import TestClient
    from pti.app import create_app

    path = tmp_path / "old.duckdb"
    with TestClient(create_app(db_path=path)) as c:
        upload(c, to_csv(malware_dns()))
    con = duckdb.connect(str(path))  # make it look like a step-1 database
    for col in ("base_tier", "base_score", "base_reason", "status", "verdict_log_count"):
        con.execute(f"ALTER TABLE cases DROP COLUMN {col}")
    con.execute("DROP TABLE case_events")
    con.close()
    with TestClient(create_app(db_path=path)) as c:
        cid = first_case(c)["id"]
        assert first_case(c)["status"] == "new"
        assert set_status(c, cid, "false_positive").json()["tier"] == "P3"
        assert set_status(c, cid, "investigating").json()["tier"] == "P1"


def test_open_filter_means_new_or_investigating(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + high_allowed(user="corp\\dave")))
    cases = client.get("/api/cases", params={"tenant": "tenant-a"}).json()
    set_status(client, cases[0]["id"], "investigating")
    set_status(client, cases[1]["id"], "tp_resolved")
    open_ids = [c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a", "status": "open"}).json()]
    assert open_ids == [cases[0]["id"]]


def test_saving_the_same_verdict_again_keeps_its_baseline(client):
    upload(client, to_csv(malware_dns(n=3, day=4)))
    cid = first_case(client)["id"]
    set_status(client, cid, "tp_resolved")
    upload(client, to_csv(malware_dns(n=2, day=25)))
    client.post("/api/cases/status", json={"ids": [cid], "status": "tp_resolved"})
    case = detail(client, cid)
    assert case["recurring"] is True and case["new_since_verdict"] == 2


def test_empty_change_is_rejected(client):
    upload(client, to_csv(malware_dns()))
    cid = first_case(client)["id"]
    assert client.post(f"/api/cases/{cid}/status", json={}).status_code == 422
    assert client.post(f"/api/cases/{cid}/status", json={"note": "   "}).status_code == 422
    assert detail(client, cid)["events"] == []


def test_history_records_who_made_the_change(client):
    upload(client, to_csv(malware_dns()))
    cid = first_case(client)["id"]
    set_status(client, cid, "investigating")
    assert detail(client, cid)["events"][0]["by"]


def test_bulk_with_unknown_status_changes_nothing(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + high_allowed(user="corp\\bob")))
    ids = [c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()]
    assert client.post("/api/cases/status", json={"ids": ids, "status": "nope"}).status_code == 422
    assert {detail(client, i)["status"] for i in ids} == {"new"}


def test_benign_drops_to_p3_and_stays_there_on_next_import(client):
    upload(client, to_csv(malware_dns(n=3, day=4)))
    cid = first_case(client)["id"]
    res = set_status(client, cid, "benign", "authorised pentest by IT, ticket in note")
    assert res.status_code == 200, res.text
    assert res.json()["tier"] == "P3"
    upload(client, to_csv(malware_dns(n=4, day=20)))
    case = detail(client, cid)
    assert (case["tier"], case["status"]) == ("P3", "benign")
    assert case["score"] <= 39
    assert case["new_since_verdict"] == 4 and case["recurring"] is False
    assert "benign" in case["reason"].lower() and "was P1" in case["reason"]


def test_benign_is_a_verdict_not_open_work(client):
    upload(client, to_csv(malware_dns(user="corp\\bob") + high_allowed(user="corp\\dave")))
    bob = next(c for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json() if c["entity"] == "corp\\bob")
    set_status(client, bob["id"], "benign")
    open_cases = client.get("/api/cases", params={"tenant": "tenant-a", "status": "open"}).json()
    assert [c["entity"] for c in open_cases] == ["corp\\dave"]
    assert [c["entity"] for c in client.get("/api/cases", params={"tenant": "tenant-a", "status": "benign"}).json()] \
        == ["corp\\bob"]


def test_reopening_a_benign_case_restores_its_tier(client):
    upload(client, to_csv(malware_dns()))
    cid = first_case(client)["id"]
    set_status(client, cid, "benign")
    assert set_status(client, cid, "investigating").json()["tier"] == "P1"


def test_relabelling_a_false_positive_as_benign_keeps_the_history(client):
    upload(client, to_csv(malware_dns()))
    cid = first_case(client)["id"]
    set_status(client, cid, "false_positive", "closed last month")
    set_status(client, cid, "benign", "really an approved tool, not a signature error")
    case = detail(client, cid)
    assert case["status"] == "benign" and case["tier"] == "P3"
    assert [e["status"] for e in case["events"]] == ["false_positive", "benign"]
