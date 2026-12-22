"""Prisma Access locations, countries (threat map), monthly trend, MTTR and the analyst triage view."""
import io
from dataclasses import replace

from openpyxl import load_workbook

from conftest import upload
from fakelog import at_location as at, high_allowed, in_month, inbound_blocked, malware_dns, to_csv

PERIOD = {"date_from": "2026-11-01", "date_to": "2026-11-30"}

DAVE, BOB = "corp\\dave", "corp\\bob"


def get(client, path, **params):
    r = client.get(path, params={"tenant": "tenant-a", **params})
    assert r.status_code == 200, r.text
    return r.json()


# ---- Prisma Access locations ---------------------------------------------------------------

def test_statistics_per_prisma_access_location(client):
    upload(client, to_csv(at(high_allowed(n=3), "Region A") + at(malware_dns(n=2, user="corp\\amy"), "Region B")))
    rows = {r["location"]: r for r in get(client, "/api/locations", **PERIOD)}
    assert rows["Region A"]["logs"] == 3 and rows["Region A"]["high_allowed"] == 3
    assert rows["Region A"]["users"] == 1 and rows["Region A"]["cases"]["P1"] == 1
    assert rows["Region B"]["logs"] == 2 and rows["Region B"]["high_allowed"] == 0


def test_statistics_and_gaps_can_be_limited_to_one_location(client):
    upload(client, to_csv(at(high_allowed(n=3), "Region A") + at(malware_dns(n=2), "Region B")))
    assert get(client, "/api/stats", **PERIOD, location="Region B")["kpis"]["logs"] == 2
    assert "G1" not in {g["id"] for g in get(client, "/api/gaps", **PERIOD, location="Region B")}
    assert "G1" in {g["id"] for g in get(client, "/api/gaps", **PERIOD, location="Region A")}


def test_gap_when_a_threat_is_blocked_at_one_location_but_allowed_at_another(client):
    allowed = high_allowed(n=2)
    blocked = [replace(e, action="reset-both", user="corp\\amy", src="10.2.0.5") for e in high_allowed(n=3)]
    upload(client, to_csv(at(allowed, "Region A") + at(blocked, "Region B")))
    g7 = next(g for g in get(client, "/api/gaps", **PERIOD) if g["id"] == "G7")
    assert g7["severity"] == "High"
    assert g7["locations"] == [{"threat": allowed[0].threat, "allowed_at": ["Region A"], "blocked_at": ["Region B"],
                                "allowed_logs": 2}]
    assert g7["logs"] == 2


# ---- countries (threat map) ----------------------------------------------------------------

def test_countries_of_inbound_attackers_and_of_allowed_outbound_traffic(client):
    inbound = [replace(e, src_country=c) for e, c in zip(inbound_blocked(n=4), ["CN", "CN", "A1", "10.0.0.0-10.255.255.255"])]
    outbound = [replace(e, dst_country="RU") for e in high_allowed(n=2)]
    blocked_out = [replace(e, dst_country="KP", action="reset-both") for e in high_allowed(n=1, user="corp\\amy")]
    upload(client, to_csv(inbound + outbound + blocked_out))
    geo = get(client, "/api/geo", **PERIOD)
    assert geo["inbound"] == [{"country": "CN", "logs": 2, "sources": 2, "allowed": 0}]
    assert geo["outbound_allowed"] == [{"country": "RU", "logs": 2, "users": 1, "high": 2}]
    assert geo["other"] == [{"code": "A1", "label": "Anonymous proxy", "logs": 1}]


# ---- trend, MTTR, false-positive rate --------------------------------------------------------

def test_monthly_trend_with_time_to_resolve_and_false_positive_rate(client, clock):
    october = in_month(high_allowed(user="corp\\olga"), "2026-10")
    upload(client, to_csv(october + high_allowed() + malware_dns()))
    ids = {c["entity"]: c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}
    clock.advance(hours=6)
    client.post(f"/api/cases/{ids[DAVE]}/status", json={"status": "tp_resolved"})
    clock.advance(hours=4)
    client.post(f"/api/cases/{ids[BOB]}/status", json={"status": "false_positive"})
    trend = {m["month"]: m for m in get(client, "/api/trend")}
    nov = trend["2026-11"]
    assert nov["high_allowed"] == 2
    assert nov["cases"] == {"P1": 1, "P2": 0, "P3": 1}  # a false positive drops to P3
    assert nov["decided"] == 2 and nov["false_positive_rate"] == 50.0
    assert nov["mttr_hours"] == 8.0                     # median of 6 h and 10 h
    assert trend["2026-10"]["decided"] == 0 and trend["2026-10"]["mttr_hours"] is None
    assert "G1" in trend["2026-11"]["gaps"] and "G1" in trend["2026-10"]["gaps"]


def test_benign_counts_as_decided_but_not_as_false_positive(client, clock):
    upload(client, to_csv(high_allowed() + malware_dns()))
    ids = {c["entity"]: c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}
    client.post(f"/api/cases/{ids[DAVE]}/status", json={"status": "benign"})
    client.post(f"/api/cases/{ids[BOB]}/status", json={"status": "false_positive"})
    nov = {m["month"]: m for m in get(client, "/api/trend")}["2026-11"]
    assert nov["decided"] == 2 and nov["false_positive_rate"] == 50.0
    assert nov["benign_rate"] == 50.0


# ---- analyst triage (overview) ----------------------------------------------------------------

def test_triage_lists_open_work_oldest_first(client, clock):
    upload(client, to_csv(high_allowed()))
    clock.advance(days=3)
    upload(client, to_csv(malware_dns()), filename="second.csv")
    clock.advance(days=1)
    t = get(client, "/api/triage")
    assert t["open"]["P1"] == {"new": 2, "investigating": 0}
    assert [c["entity"] for c in t["oldest_open"]] == ["corp\\dave", "corp\\bob"]
    assert t["oldest_open"][0]["age_days"] == 4
    assert t["open_p1_p2"] == 2                      # how many open P1/P2 cases exist beyond the short list
    assert all(isinstance(c["score"], (int, float)) for c in t["oldest_open"])  # the tie-breaker is shown
    assert t["new_last_import"] == 1
    assert t["decided_pct"] == 0.0
    ids = [c["id"] for c in t["oldest_open"]]
    client.post(f"/api/cases/{ids[0]}/status", json={"status": "investigating"})
    t = get(client, "/api/triage")
    assert t["open"]["P1"] == {"new": 1, "investigating": 1}


# ---- reports per location and anonymised site names -----------------------------------------

def test_report_for_one_location_with_trend_locations_and_countries(client):
    upload(client, to_csv(at(high_allowed(), "Region A") + at(malware_dns(), "Region B")))
    r = client.post("/api/reports", json={"tenant": "tenant-a", "month": "2026-11", "location": "Region A"})
    assert r.status_code == 201, r.text
    rep = r.json()
    assert rep["location"] == "Region A" and "Region A" in rep["title"]
    dave = [c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()
            if c["entity"] == "corp\\dave"]
    found = client.get(f"/api/reports/{rep['id']}/findings").json()["findings"]
    assert [i for f in found for i in f["case_ids"]] == dave
    wb = load_workbook(io.BytesIO(client.get(f"/api/reports/{rep['id']}/xlsx").content))
    assert {"Trend", "Locations", "Countries"} <= set(wb.sheetnames)


def test_site_names_in_prisma_access_location_are_anonymised(client):
    upload(client, to_csv(at(high_allowed(), "Branchsite:AP-TOKYO-1")))
    csv_text = client.get("/api/export/logs.csv", params={"tenant": "tenant-a", "anonymize": "true"}).text
    assert "Branchsite" not in csv_text and "site-" in csv_text
    rows = {r["location"] for r in get(client, "/api/locations", **PERIOD)}
    assert rows == {"Branchsite:AP-TOKYO-1"}       # the tool itself shows real names
