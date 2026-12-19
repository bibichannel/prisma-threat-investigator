"""Follow-up actions: one short action per indicator (Block, Clean host, ...) that the customer can filter on."""
import io
from dataclasses import replace

from openpyxl import load_workbook

from conftest import upload
from fakelog import high_allowed, in_month, inbound_blocked, malware_dns, proxy_noise, to_csv


def case_of(client, category):
    cases = client.get("/api/cases", params={"tenant": "tenant-a"}).json()
    return next(c["id"] for c in cases if c["category"] == category)


def detail(client, case_id):
    return client.get(f"/api/cases/{case_id}").json()


def row(case, value):
    return next(r for r in case["followup"]["rows"] if r["target"] == value)


def verdict(client, case_id, status):
    assert client.post(f"/api/cases/{case_id}/status", json={"status": status}).status_code == 200


def override(client, case_id, kind, value, action):
    return client.put(f"/api/cases/{case_id}/followup", json={"type": kind, "target": value, "action": action})


def test_open_sinkholed_dns_case_needs_further_review(client):
    upload(client, to_csv(malware_dns()))
    case = detail(client, case_of(client, "dns-malware"))
    r = row(case, "evil-cdn.test")
    assert (r["type"], r["action"], r["already_blocked"]) == ("domain", "Further review", True)
    assert case["followup"]["action"] == "Further review"


def test_true_positive_already_sinkholed_means_clean_host_not_block(client):
    upload(client, to_csv(malware_dns()))
    cid = case_of(client, "dns-malware")
    verdict(client, cid, "tp_resolved")
    case = detail(client, cid)
    r = row(case, "evil-cdn.test")
    assert r["action"] == "Clean host"
    assert "already" in r["reason"].lower()
    assert case["followup"]["action"] == "Clean host"


def test_true_positive_let_through_means_block(client):
    upload(client, to_csv(high_allowed()))
    cid = case_of(client, "inline-cloud-exploit")
    assert row(detail(client, cid), "198.51.100.7")["action"] == "Investigate"  # open, but it reached the target
    verdict(client, cid, "tp_resolved")
    r = row(detail(client, cid), "198.51.100.7")
    assert (r["type"], r["action"], r["already_blocked"]) == ("ip", "Block", False)


def test_not_a_threat_needs_no_action(client):
    upload(client, to_csv(high_allowed()))
    cid = case_of(client, "inline-cloud-exploit")
    verdict(client, cid, "false_positive")
    case = detail(client, cid)
    assert {r["action"] for r in case["followup"]["rows"]} == {"No action"}
    assert case["followup"]["action"] == "No action"


def test_blocked_inbound_attack_needs_no_action(client):
    upload(client, to_csv(inbound_blocked()))
    cid = case_of(client, "code-execution")
    verdict(client, cid, "tp_resolved")
    r = row(detail(client, cid), "203.0.113.1")
    assert (r["action"], r["already_blocked"]) == ("No action", True)


def test_proxy_avoidance_is_a_policy_matter(client):
    events = [replace(e, file_name=e.threat.split(":")[1]) for e in proxy_noise(n=6)]  # DNS events carry the domain
    upload(client, to_csv(events))
    case = detail(client, case_of(client, "dns-proxy"))
    assert case["followup"]["rows"]
    assert {r["action"] for r in case["followup"]["rows"]} == {"Tune policy"}
    assert case["followup"]["action"] == "Tune policy"


def test_analyst_overrides_and_resets_the_suggestion(client):
    upload(client, to_csv(malware_dns()))
    cid = case_of(client, "dns-malware")
    res = override(client, cid, "domain", "evil-cdn.test", "Investigate")
    assert res.status_code == 200, res.text
    r = row(res.json(), "evil-cdn.test")
    assert (r["action"], r["suggested"], r["overridden"]) == ("Investigate", "Further review", True)
    assert r["reason"].startswith("Chosen by the analyst")
    assert case_of(client, "dns-malware") == cid
    r = row(override(client, cid, "domain", "evil-cdn.test", None).json(), "evil-cdn.test")
    assert (r["action"], r["overridden"]) == ("Further review", False)


def test_override_rejects_unknown_action_and_case(client):
    upload(client, to_csv(malware_dns()))
    cid = case_of(client, "dns-malware")
    assert override(client, cid, "domain", "evil-cdn.test", "Add exception").status_code == 422
    assert override(client, "C-9999", "domain", "evil-cdn.test", "Block").status_code == 404


def test_case_list_shows_the_strongest_action(client):
    upload(client, to_csv(malware_dns() + high_allowed()))
    verdict(client, case_of(client, "inline-cloud-exploit"), "tp_resolved")
    actions = {c["category"]: c["followup_action"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}
    assert actions == {"dns-malware": "Further review", "inline-cloud-exploit": "Block"}


def test_block_still_allowed_in_a_later_month_is_flagged(client):
    upload(client, to_csv(high_allowed()))
    cid = case_of(client, "inline-cloud-exploit")
    verdict(client, cid, "tp_resolved")
    assert row(detail(client, cid), "198.51.100.7")["still_allowed"] is None
    upload(client, to_csv(in_month(high_allowed(n=3), "2026-12")))
    r = row(detail(client, cid), "198.51.100.7")
    assert r["still_allowed"] == {"since": "2026-11", "logs": 3}


def test_block_that_took_effect_is_not_flagged(client):
    upload(client, to_csv(high_allowed()))
    cid = case_of(client, "inline-cloud-exploit")
    verdict(client, cid, "tp_resolved")
    blocked = [replace(e, action="reset-both") for e in in_month(high_allowed(n=2), "2026-12")]
    upload(client, to_csv(blocked))
    assert row(detail(client, cid), "198.51.100.7")["still_allowed"] is None


def test_reports_carry_the_actions(client):
    upload(client, to_csv(malware_dns() + high_allowed()))
    verdict(client, case_of(client, "inline-cloud-exploit"), "tp_resolved")
    verdict(client, case_of(client, "dns-malware"), "tp_resolved")
    rid = client.post("/api/reports", json={"tenant": "tenant-a", "month": "2026-11"}).json()["id"]
    wb = load_workbook(io.BytesIO(client.get(f"/api/reports/{rid}/xlsx").content))
    ws = wb["Actions"]
    header = [c.value for c in ws[1]]
    assert header[:6] == ["Action", "Target type", "Target", "Case", "Already blocked", "Reason"]
    rows = [[c.value for c in r] for r in ws.iter_rows(min_row=2)]
    assert rows[0][:3] == ["Block", "ip", "198.51.100.7"]  # strongest action first
    assert ["Clean host", "domain", "evil-cdn.test"] in [r[:3] for r in rows]
    assert ws.auto_filter.ref

    from docx import Document
    doc = Document(io.BytesIO(client.get(f"/api/reports/{rid}/docx").content))
    cells = {cell.text for t in doc.tables for r in t.rows for cell in r.cells}
    assert {"Block", "198.51.100.7", "Clean host", "evil-cdn.test"} <= cells
