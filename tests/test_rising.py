"""What is growing: MITRE techniques and threat names (malware families), this month vs the month before."""
from conftest import upload
from fakelog import high_allowed, in_month, malware_dns, parked_noise, proxy_noise, to_csv


def rising(client, month="2026-11", **params):
    r = client.get("/api/rising", params={"tenant": "tenant-a", "month": month, **params})
    assert r.status_code == 200, r.text
    return r.json()


def test_techniques_compare_this_month_with_the_month_before(client):
    upload(client, to_csv(in_month(malware_dns(n=1) + proxy_noise(n=6), "2026-10")
                          + malware_dns(n=3) + high_allowed(n=2) + proxy_noise(n=2)))
    r = rising(client)
    assert (r["month"], r["previous"]) == ("2026-11", "2026-10")
    rows = {t["technique"]: t for t in r["techniques"]}
    assert rows["T1059"] == {"technique": "T1059", "name": "Command and Scripting Interpreter",
                             "logs": 2, "previous_logs": 0, "change": 2, "change_pct": None, "cases": 1,
                             "new": True}
    assert (rows["T1071.004"]["logs"], rows["T1071.004"]["previous_logs"]) == (3, 1)
    assert rows["T1071.004"]["change_pct"] == 200.0 and not rows["T1071.004"]["new"]
    assert rows["T1090"]["change"] == -4
    assert [t["technique"] for t in r["techniques"]] == ["T1059", "T1071.004", "T1090"]  # biggest rise first


def test_threat_names_are_compared_and_noise_left_out(client):
    upload(client, to_csv(in_month(malware_dns(n=1), "2026-10") + malware_dns(n=3) + high_allowed(n=2)
                          + parked_noise(n=9) + proxy_noise(n=4)))
    r = rising(client)
    threats = {t["threat"]: t for t in r["threats"]}
    assert set(threats) == {"generic:evil-cdn.test", "Inline Cloud Analyzed CMD Injection Traffic Detection"}
    new = threats["Inline Cloud Analyzed CMD Injection Traffic Detection"]
    assert (new["category"], new["logs"], new["new"]) == ("inline-cloud-exploit", 2, True)
    assert threats["generic:evil-cdn.test"]["change"] == 2
    assert all(t["technique"] != "T1583.001" for t in r["techniques"])   # parked domains are noise


def test_first_month_has_nothing_to_compare(client):
    upload(client, to_csv(malware_dns()))
    r = rising(client)
    assert r["previous"] is None
    assert all(t["new"] and t["previous_logs"] == 0 for t in r["techniques"])


def test_rising_follows_the_location(client):
    from fakelog import at_location
    upload(client, to_csv(malware_dns() + at_location(high_allowed(), "Other Region")))
    r = rising(client, location="Other Region")
    assert [t["technique"] for t in r["techniques"]] == ["T1059"]


def test_bad_month_is_rejected(client):
    upload(client, to_csv(malware_dns()))
    assert client.get("/api/rising", params={"tenant": "tenant-a", "month": "Nov"}).status_code == 422
