"""Raw logs older than the period of their tenant (3 months by default) are purged; cases and verdicts stay. Month-over-month numbers."""
from dataclasses import replace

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


# ---- a period per tenant (#105) --------------------------------------------------------------------

def settings(client):
    return {t["tenant"]: t for t in client.get("/api/settings/retention").json()["tenants"]}


def keep(client, months, tenant="tenant-a", confirm=False):
    return client.put("/api/settings/retention", json={"periods": {tenant: months}, "confirm_delete": confirm})


def log_months(client, tenant="tenant-a"):
    logs = client.get("/api/search", params={"q": "evil-cdn.test", "tenant": tenant}).json()["logs"]
    return sorted({l["time_generated"][:7] for l in logs})


def test_every_tenant_starts_at_three_months_and_can_get_its_own_period(client):
    upload(client, to_csv(dns(9, 1, 3) + dns(11, 20, 2)))
    upload(client, to_csv(dns(11, 20, 1)), tenant="tenant-b")
    a = settings(client)["tenant-a"]
    assert (a["months"], a["logs"], a["oldest"][:10], a["newest"][:10]) == (3, 5, "2026-09-01", "2026-11-20")
    assert keep(client, 12).status_code == 200
    assert {t: s["months"] for t, s in settings(client).items()} == {"tenant-a": 12, "tenant-b": 3}


def test_logs_are_kept_for_the_period_of_their_tenant(client):
    for tenant in ("tenant-a", "tenant-b"):
        upload(client, to_csv(dns(7, 1, 2)), tenant=tenant)
    keep(client, 6)
    for tenant in ("tenant-a", "tenant-b"):
        upload(client, to_csv(dns(11, 20, 1)), tenant=tenant)
    assert log_months(client) == ["2026-07", "2026-11"]
    assert log_months(client, "tenant-b") == ["2026-11"]


def test_keep_everything_never_deletes(client):
    upload(client, to_csv(dns(1, 1, 2)))
    keep(client, 0)
    upload(client, to_csv([replace(e, time=e.time.replace("2026", "2029")) for e in dns(11, 20, 1)]))
    assert log_months(client) == ["2026-01", "2029-11"]


def test_a_shorter_period_says_what_it_deletes_and_needs_a_confirmation(client):
    upload(client, to_csv(dns(3, 1, 4)))
    keep(client, 12)
    upload(client, to_csv(dns(7, 1, 3) + dns(11, 20, 2)))
    assert settings(client)["tenant-a"]["deletes"] == {"3": 7, "6": 4, "12": 0, "24": 0, "0": 0}
    refused = keep(client, 3)
    assert refused.status_code == 409 and "7 logs" in refused.json()["detail"]
    assert settings(client)["tenant-a"]["months"] == 12 and len(log_months(client)) == 3
    assert keep(client, 3, confirm=True).status_code == 200
    assert log_months(client) == ["2026-11"]
    case = the_case(client)
    assert case["log_count"] == 9 and case["first_ts"].startswith("2026-03-01")


def test_a_refused_change_leaves_every_tenant_as_it_was(client):
    upload(client, to_csv(dns(9, 1, 1)))
    upload(client, to_csv(dns(9, 1, 1)), tenant="tenant-b")
    for bad in ({"tenant-a": 12, "tenant-b": 5}, {"tenant-a": 12, "nobody": 12}):
        assert client.put("/api/settings/retention", json={"periods": bad}).status_code == 422
    assert settings(client)["tenant-a"]["months"] == 3


def test_a_longer_period_does_not_count_deleted_logs_twice(client):
    upload(client, to_csv(dns(7, 1, 4)))
    upload(client, to_csv(dns(11, 20, 2)))  # July is deleted
    keep(client, 12)
    again = upload(client, to_csv(dns(7, 1, 4))).json()
    assert (again["rows"], again["expired"]) == (0, 4)
    assert the_case(client)["log_count"] == 6


def test_logs_deleted_by_an_earlier_version_are_not_counted_twice(tmp_path, http_factory):
    """Databases from before the setting do not say up to when logs were deleted."""
    import duckdb
    from fastapi.testclient import TestClient
    from pti.app import create_app
    path = tmp_path / "old.duckdb"
    with TestClient(create_app(path, http_factory=http_factory)) as old:
        upload(old, to_csv(dns(7, 1, 4)))
        upload(old, to_csv(dns(11, 20, 2)))
    with duckdb.connect(str(path)) as con:
        con.execute("DROP TABLE log_retention")
    with TestClient(create_app(path, http_factory=http_factory)) as new:
        keep(new, 24)
        assert upload(new, to_csv(dns(7, 1, 4))).json()["expired"] == 4
        assert the_case(new)["log_count"] == 6


def test_insights_compares_all_the_months_kept(client):
    upload(client, to_csv(dns(6, 1, 1)))
    keep(client, 12)
    upload(client, to_csv(dns(7, 1, 1) + dns(8, 5, 1) + dns(11, 28, 1)))
    months = client.get("/api/months", params={"tenant": "tenant-a", "month": "2026-11", "months": 12}).json()["months"]
    assert [m["month"] for m in months if m["state"] == "ok"] == ["2026-06", "2026-07", "2026-08", "2026-11"]
