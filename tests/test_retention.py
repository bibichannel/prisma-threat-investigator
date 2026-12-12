"""Raw logs older than 3 months are purged; cases and verdicts stay. Month-over-month numbers."""
from conftest import upload
from fakelog import Event, high_allowed, malware_dns, to_csv


def dns(month: int, day: int, n: int, user="corp\\bob"):
    return [Event(time=f"2026-{month:02d}-{day:02d} 10:{i:02d}:00 UTC", severity="Medium", threat="generic:evil-cdn.test",
                  category="dns-malware", user=user, file_name="evil-cdn.test", action="sinkhole") for i in range(n)]


def the_case(client):
    [c] = client.get("/api/cases", params={"tenant": "tenant-a"}).json()
    return c


def test_logs_older_than_three_months_before_the_newest_log_are_purged(client):
    upload(client, to_csv(dns(7, 1, 4)))
    cid = the_case(client)["id"]
    client.post(f"/api/cases/{cid}/status", json={"status": "tp_resolved", "note": "reimaged"})
    upload(client, to_csv(dns(11, 20, 2)))
    assert client.get("/api/search", params={"q": "evil-cdn.test"}).json()["total_logs"] == 2  # July gone
    case = client.get(f"/api/cases/{cid}").json()
    assert case["log_count"] == 6           # history still counted
    assert case["first_ts"].startswith("2026-07-01")
    assert case["status"] == "tp_resolved"
    assert case["recurring"] is True and case["new_since_verdict"] == 2
    assert [e["note"] for e in case["events"]] == ["reimaged"]


def test_logs_within_three_months_are_kept(client):
    upload(client, to_csv(dns(9, 1, 3) + dns(11, 20, 2)))
    assert client.get("/api/search", params={"q": "evil-cdn.test"}).json()["total_logs"] == 5


def test_purge_is_per_tenant(client):
    upload(client, to_csv(dns(7, 1, 3)), tenant="tenant-b")
    upload(client, to_csv(dns(11, 20, 2)), tenant="tenant-a")
    assert client.get("/api/search", params={"q": "evil-cdn.test", "tenant": "tenant-b"}).json()["total_logs"] == 3


def test_case_whose_logs_were_all_purged_keeps_its_verdict(client):
    upload(client, to_csv(dns(6, 1, 2, user="corp\\old")))
    old = the_case(client)["id"]
    client.post(f"/api/cases/{old}/status", json={"status": "false_positive"})
    upload(client, to_csv(dns(11, 20, 1, user="corp\\new")))
    case = client.get(f"/api/cases/{old}").json()
    assert (case["status"], case["tier"], case["log_count"]) == ("false_positive", "P3", 2)
    assert case["evidence"] == []


def test_month_over_month_numbers(client):
    upload(client, to_csv(dns(10, 5, 3) + dns(11, 6, 5) + high_allowed(user="corp\\dave")))
    months = client.get("/api/overview", params={"tenant": "tenant-a"}).json()["months"]
    by = {m["month"]: m for m in months}
    assert list(by) == ["2026-10", "2026-11"]
    assert by["2026-10"]["logs"] == 3 and by["2026-11"]["logs"] == 7
    assert by["2026-11"]["high_allowed"] == 2
    assert by["2026-10"]["new_cases"] == 1 and by["2026-11"]["new_cases"] == 1
    assert by["2026-11"]["active_cases"]["P1"] == 2


def test_reimporting_purged_logs_does_not_count_them_twice(client):
    upload(client, to_csv(dns(7, 1, 4)))
    upload(client, to_csv(dns(11, 20, 2)))
    again = upload(client, to_csv(dns(7, 1, 4))).json()
    assert (again["rows"], again["expired"]) == (0, 4)
    assert the_case(client)["log_count"] == 6
