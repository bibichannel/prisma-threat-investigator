"""Insights: the chosen month against the months before it (what changed, what repeats, which fixes stay open)."""
from dataclasses import replace

import pytest

from conftest import upload
from fakelog import Event, at_location, high_allowed, in_month, inbound_blocked, malware_dns, parked_noise, proxy_noise, to_csv


def compare(client, month="2026-11", **params):
    r = client.get("/api/months", params={"tenant": "tenant-a", "month": month, **params})
    assert r.status_code == 200, r.text
    return r.json()


def on_day(events, day):
    return [replace(e, time=e.time[:8] + f"{day:02d}" + e.time[10:]) for e in events]


def last_day(month="2026-11", day=30):
    """A harmless log at the end of the month, so the month counts as complete."""
    return in_month(on_day(parked_noise(n=1), day), month)


def measure(result, id_):
    return next(m for m in result["measures"] if m["id"] == id_)


def tracked(result):
    return {(t["kind"], t["name"]): t for t in result["track"]["rows"]}


def test_measures_per_month(client):
    upload(client, to_csv(in_month(high_allowed(n=1), "2026-09") + last_day("2026-09") + in_month(high_allowed(n=2), "2026-10")
                          + high_allowed(n=4) + inbound_blocked() + last_day()))
    r = compare(client)
    assert [m["month"] for m in r["months"]] == ["2026-09", "2026-10", "2026-11"]
    assert measure(r, "high_allowed")["values"] == [1, 2, 4]
    assert measure(r, "high_allowed")["change"] == 2
    assert measure(r, "high_allowed")["note"] == "Up every month since September"
    assert r["days"] is None


def test_months_go_back_only_as_far_as_the_chosen_range_and_the_logs(client):
    upload(client, to_csv(sum([in_month(high_allowed(), f"2026-{m}") for m in ("09", "10", "11")], []) + last_day()))
    assert len(compare(client, months=2)["months"]) == 2
    assert len(compare(client, months=12)["months"]) == 3
    assert client.get("/api/months", params={"tenant": "tenant-a", "month": "2026-11", "months": 0}).status_code == 422
    assert client.get("/api/months", params={"tenant": "tenant-a", "month": "11/2026"}).status_code == 422


def test_a_month_without_logs_in_between_is_missing_not_zero(client):
    upload(client, to_csv(in_month(high_allowed(), "2026-09") + high_allowed() + last_day()))
    r = compare(client)
    assert [(m["month"], m["state"]) for m in r["months"]] == [("2026-09", "ok"), ("2026-10", "missing"), ("2026-11", "ok")]
    assert measure(r, "high_allowed")["values"] == [2, None, 2]
    assert measure(r, "high_allowed")["change"] is None
    row = tracked(r)[("user", "corp\\dave")]
    assert row["counts"] == [2, None, 2] and row["status"] == "every"


def test_a_month_in_progress_compares_the_same_days_of_every_month(client):
    october = in_month(high_allowed(n=2) + on_day(high_allowed(n=3), 25), "2026-10")
    upload(client, to_csv(october + high_allowed(n=1) + on_day(parked_noise(n=1), 10)))
    r = compare(client)
    assert r["days"] == 10
    assert measure(r, "high_allowed")["values"] == [2, 1]
    # what was seen later in October is still not new in November
    assert tracked(r)[("user", "corp\\dave")]["counts"] == [5, 1]
    # an earlier month is over: all its days count, even when it was quiet at the end
    assert compare(client, month="2026-10")["days"] is None


def test_a_month_partly_deleted_by_retention_is_not_compared(client):
    september = [replace(e, time=e.time.replace("2026-11-05", "2026-09-28")) for e in high_allowed(n=2)]
    upload(client, to_csv(september + in_month(high_allowed(), "2026-10") + in_month(high_allowed(), "2026-12")
                          + last_day("2026-12", 20)))
    r = compare(client, month="2026-12")  # logs are kept from 2026-09-19
    assert r["months"][0] == {"month": "2026-09", "state": "incomplete"}
    assert measure(r, "high_allowed")["values"] == [None, 2, None, 2]


def test_noise_is_left_out_of_the_measures_and_counted(client):
    invalid = [replace(e, category="dns-benign", severity="High", action="deny") for e in inbound_blocked(n=3)]
    ssl = [Event(threat="Non-RFC Compliant SSL Traffic", category="protocol-anomaly", action="alert")] * 1
    upload(client, to_csv(proxy_noise(n=6) + parked_noise(n=5) + invalid + ssl + high_allowed(n=2) + last_day()))
    r = compare(client)
    assert r["noise"] == 6 + 5 + 3 + 1 + 1
    assert measure(r, "other_allowed")["values"] == [0]
    assert measure(r, "high_allowed")["values"] == [2]


def test_a_verdict_does_not_change_the_cases_of_a_month(client):
    upload(client, to_csv(in_month(high_allowed(user="corp\\olga"), "2026-10") + high_allowed() + last_day()))
    before = measure(compare(client), "p1_cases")["values"]
    for c in client.get("/api/cases", params={"tenant": "tenant-a", "tier": "P1"}).json():
        client.post(f"/api/cases/{c['id']}/status", json={"status": "false_positive"})
    assert before == [1, 1] and measure(compare(client), "p1_cases")["values"] == before


def test_users_with_a_case_in_both_months(client):
    upload(client, to_csv(in_month(high_allowed() + malware_dns(), "2026-10") + high_allowed() + malware_dns(user="corp\\amy")
                          + last_day()))
    m = measure(compare(client), "users")
    assert m["values"] == [2, 2] and m["note"] == "1 of them also had one in October"


def test_new_back_again_every_month_and_gone(client):
    def seen(user, *months):
        return sum([in_month(malware_dns(user=f"corp\\{user}"), f"2026-{m}") for m in months], [])
    upload(client, to_csv(seen("new", "11") + seen("back", "09", "11") + seen("always", "09", "10", "11")
                          + seen("two", "10", "11") + seen("gone", "09", "10") + seen("old", "09") + last_day()))
    rows = tracked(compare(client))
    got = {name.split("\\")[1]: (t["status"], t["streak"]) for (kind, name), t in rows.items() if kind == "user"}
    assert got == {"new": ("new", 1), "back": ("back", 1), "always": ("every", 3), "two": ("repeat", 2), "gone": ("gone", 0)}
    domain = rows[("domain", "evil-cdn.test")]
    assert domain["counts"] == [4, 3, 4] and domain["status"] == "every"  # users per month


def test_gone_is_not_claimed_while_the_month_is_in_progress(client):
    upload(client, to_csv(in_month(malware_dns(), "2026-10") + on_day(parked_noise(n=1), 10)))
    assert tracked(compare(client))[("user", "corp\\bob")]["status"] == "not_yet"


def test_nothing_is_called_new_without_an_earlier_month(client):
    upload(client, to_csv(high_allowed() + malware_dns() + last_day()))
    r = compare(client)
    assert {t["status"] for t in r["track"]["rows"]} == {None}
    assert measure(r, "high_allowed")["change"] is None and measure(r, "high_allowed")["note"] is None


def test_threats_say_what_was_let_through(client):
    upload(client, to_csv(high_allowed(n=2) + inbound_blocked(n=4) + last_day()))
    rows = tracked(compare(client))
    assert rows[("threat", "Inline Cloud Analyzed CMD Injection Traffic Detection")]["what"] == "High, 2 let through"
    assert rows[("threat", "Router Remote Code Execution Vulnerability")]["what"] == "Critical, from the internet, all stopped"


def test_the_list_is_capped_per_kind_and_status_and_says_how_many_there_are(client):
    events = sum([malware_dns(user=f"corp\\u{i:02d}", n=1) for i in range(30)], [])
    upload(client, to_csv(in_month(high_allowed(), "2026-10") + events + last_day()))
    track = compare(client)["track"]
    assert sum(t["kind"] == "user" and t["status"] == "new" for t in track["rows"]) == 10
    assert track["totals"]["user"] == 31


def test_fixes_are_ordered_by_what_they_stop_and_say_how_long_they_are_open(client):
    upload(client, to_csv(in_month(high_allowed(), "2026-09") + in_month(high_allowed(), "2026-10") + high_allowed()
                          + proxy_noise(n=50) + last_day()))
    fixes = compare(client)["fixes"]
    assert [(g["id"], g["months_open"]) for g in fixes] == [("G1", 3), ("G2", 1)]
    assert fixes[0]["fix"] and fixes[0]["reduction"]["high_allowed"] == 2


def test_locations_and_countries_against_the_month_before(client):
    october = at_location(in_month(high_allowed(n=1), "2026-10"), "Region A")
    november = at_location(high_allowed(n=3), "Region A") + at_location(malware_dns(), "Region B")
    attacks = [replace(e, src_country="CN") for e in inbound_blocked(n=4)]
    upload(client, to_csv(october + november + attacks + last_day()))
    r = compare(client)
    assert {"name": "Region A", "now": 3, "before": 1} in r["locations"]
    assert r["countries"] == [{"name": "CN", "now": 4, "before": 0}]


def test_one_location_only(client):
    upload(client, to_csv(at_location(high_allowed(n=3), "Region A") + at_location(malware_dns(), "Region B") + last_day()))
    r = compare(client, location="Region B")
    assert measure(r, "high_allowed")["values"] == [0]
    assert {t["name"] for t in r["track"]["rows"]} == {"corp\\bob", "evil-cdn.test"}


def test_unknown_month_or_tenant_has_no_figures(client):
    upload(client, to_csv(high_allowed()))
    assert compare(client, month="2025-01")["months"] == []


@pytest.mark.parametrize("gap", ["G1", "G2", "G3", "G4", "G5", "G6", "G7"])
def test_every_gap_has_a_short_fix(gap):
    from pti import gaps
    assert gaps.FIX[gap]
