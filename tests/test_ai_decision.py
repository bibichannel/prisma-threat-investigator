"""Deciding on an AI proposal: accept, edit or reject it (issue #50).

The model is the scripted FakeModel from conftest; nothing reaches a real gateway."""
from conftest import proposal
from test_ai import a_case, configure, run_to_end


def decide(client, run_id, **body):
    return client.post(f"/api/ai/runs/{run_id}/decision", json=body)


def a_proposal(client, model, **changes) -> tuple[str, dict]:
    configure(client)
    case_id = a_case(client)
    model.script = [proposal(**changes)]
    run = run_to_end(client, case_id)
    assert run["status"] == "done", run
    return case_id, run


def row(case, value):
    return next(r for r in case["followup"]["rows"] if r["target"] == value)


def test_accept_sets_status_note_and_followups_marked_ai_assisted(client, model, monkeypatch):
    from pti import verdicts
    monkeypatch.setattr(verdicts, "analyst", lambda: "analyst-zed")
    case_id, run = a_proposal(client, model)
    r = decide(client, run["id"], decision="accept")
    assert r.status_code == 200, r.text
    decided = r.json()
    assert decided["decision"]["kind"] == "accepted" and decided["decision"]["by"] == "analyst-zed"
    case = client.get(f"/api/cases/{case_id}").json()
    assert case["status"] == "tp_resolved"
    event = case["events"][-1]
    assert event["status"] == "tp_resolved" and event["note"] == "Sinkholed lookups of a malicious domain.\n\n- No connection reached it.\n- Scan the host."
    assert event["by"] == "analyst-zed" and event["ai_run"] == run["id"]
    fu = row(case, "evil-cdn.test")
    assert fu["action"] == "Investigate" and fu["overridden"]
    assert fu["ai_run"] == run["id"] and fu["reason"].startswith(f"Set by accepting AI run #{run['id']}; the tool suggested")


def test_reject_needs_a_reason_and_leaves_the_case_unchanged(client, model):
    case_id, run = a_proposal(client, model)
    before = client.get(f"/api/cases/{case_id}").json()
    assert decide(client, run["id"], decision="reject").status_code == 422
    assert decide(client, run["id"], decision="reject", reason="   ").status_code == 422
    r = decide(client, run["id"], decision="reject", reason="The domain is our CDN test host.")
    assert r.status_code == 200, r.text
    assert r.json()["decision"]["kind"] == "rejected"
    assert r.json()["decision"]["reason"] == "The domain is our CDN test host."
    after = client.get(f"/api/cases/{case_id}").json()
    assert after["status"] == before["status"] == "new"
    assert after["events"] == before["events"] and after["followup"] == before["followup"]


def test_a_run_is_decided_once(client, model):
    case_id, run = a_proposal(client, model)
    assert decide(client, run["id"], decision="reject", reason="Not convinced.").status_code == 200
    assert decide(client, run["id"], decision="accept").status_code == 409
    assert client.get(f"/api/cases/{case_id}").json()["status"] == "new"
    assert client.get(f"/api/ai/runs/{run['id']}").json()["decision"]["kind"] == "rejected"


def test_only_a_finished_run_with_a_proposal_can_be_decided(client, model):
    from conftest import reply
    configure(client)
    case_id = a_case(client)
    model.script = [reply("done")] * 3  # stops without a proposal: the run fails
    run = run_to_end(client, case_id)
    assert run["status"] == "failed"
    assert decide(client, run["id"], decision="accept").status_code == 409
    assert decide(client, 9999, decision="accept").status_code == 404


def test_a_case_changed_since_the_run_started_needs_confirmation(client, model):
    case_id, run = a_proposal(client, model)
    assert client.get(f"/api/ai/runs/{run['id']}").json()["case_changed"] is False
    client.post(f"/api/cases/{case_id}/status", json={"status": "investigating", "note": "calling the user"})
    assert client.get(f"/api/ai/runs/{run['id']}").json()["case_changed"] is True
    r = decide(client, run["id"], decision="accept")
    assert r.status_code == 409 and "changed" in r.json()["detail"]
    assert client.get(f"/api/cases/{case_id}").json()["status"] == "investigating"
    assert decide(client, run["id"], decision="accept", confirm=True).status_code == 200
    assert client.get(f"/api/cases/{case_id}").json()["status"] == "tp_resolved"


def test_edit_applies_the_edited_values_and_stores_what_changed(client, model):
    case_id, run = a_proposal(client, model)
    r = decide(client, run["id"], decision="edit", edits={
        "verdict": "benign", "note": "Our CDN health check.",
        "followups": [{"kind": "domain", "value": "evil-cdn.test", "action": "No action"}]})
    assert r.status_code == 200, r.text
    d = r.json()["decision"]
    assert d["kind"] == "edited"
    assert d["edits"] == {"verdict": {"from": "tp_resolved", "to": "benign"},
                          "note": {"from": "Sinkholed lookups of a malicious domain.\n\n- No connection reached it.\n- Scan the host.",
                                   "to": "Our CDN health check."},
                          "followups": [{"value": "evil-cdn.test", "from": "Investigate", "to": "No action"}]}
    case = client.get(f"/api/cases/{case_id}").json()
    assert case["status"] == "benign"
    assert case["events"][-1]["note"] == "Our CDN health check." and case["events"][-1]["ai_run"] == run["id"]
    assert row(case, "evil-cdn.test")["action"] == "No action"


def test_an_edit_that_changes_only_the_verdict_records_just_that(client, model):
    case_id, run = a_proposal(client, model)
    d = decide(client, run["id"], decision="edit", edits={"verdict": "false_positive"}).json()["decision"]
    assert d["kind"] == "edited" and list(d["edits"]) == ["verdict"]
    assert row(client.get(f"/api/cases/{case_id}").json(), "evil-cdn.test")["action"] == "Investigate"


def test_edit_rejects_unknown_values(client, model):
    case_id, run = a_proposal(client, model)
    assert decide(client, run["id"], decision="edit", edits={"verdict": "maybe"}).status_code == 422
    assert decide(client, run["id"], decision="edit", edits={"priority": "P1"}).status_code == 422
    assert decide(client, run["id"], decision="edit", edits={
        "followups": [{"kind": "domain", "value": "evil-cdn.test", "action": "Nuke"}]}).status_code == 422
    assert decide(client, run["id"], decision="maybe").status_code == 422
    assert client.get(f"/api/ai/runs/{run['id']}").json()["decision"] is None
    assert client.get(f"/api/cases/{case_id}").json()["status"] == "new"


def test_a_proposed_followup_for_no_indicator_of_the_case_is_not_applied(client, model):
    followups = [{"kind": "domain", "value": "evil-cdn.test", "action": "Investigate", "why": "Known bad."},
                 {"kind": "host", "value": "laptop-17", "action": "Clean host", "why": "Scan it."}]
    case_id, run = a_proposal(client, model, followups=followups)
    d = decide(client, run["id"], decision="accept").json()["decision"]
    assert d["applied"]["followups"] == [{"kind": "domain", "value": "evil-cdn.test", "action": "Investigate"}]
    assert d["applied"]["skipped"] == [{"kind": "host", "value": "laptop-17", "action": "Clean host"}]
    assert [r["target"] for r in client.get(f"/api/cases/{case_id}").json()["followup"]["rows"]] == ["evil-cdn.test"]


def test_the_case_shows_every_followup_with_its_why_and_the_open_questions_of_the_accepted_run(client, model):
    followups = [{"kind": "domain", "value": "evil-cdn.test", "action": "Investigate", "why": "Known bad."},
                 {"kind": "host", "value": "laptop-17", "action": "Clean host", "why": "Scan it."}]
    case_id, run = a_proposal(client, model, followups=followups,
                              open_questions=["Which process made the lookups?", "Did the scan finish?"])
    assert client.get(f"/api/cases/{case_id}").json()["ai_result"] is None
    decide(client, run["id"], decision="accept")
    ai = client.get(f"/api/cases/{case_id}").json()["ai_result"]
    assert ai["run"] == run["id"] and ai["kind"] == "accepted"
    assert ai["followups"] == [
        {"kind": "domain", "value": "evil-cdn.test", "action": "Investigate", "why": "Known bad.", "applied": True},
        {"kind": "host", "value": "laptop-17", "action": "Clean host", "why": "Scan it.", "applied": False}]
    assert ai["open_questions"] == ["Which process made the lookups?", "Did the scan finish?"]


def test_the_case_shows_the_edited_action_and_nothing_from_a_rejected_run(client, model):
    case_id, run = a_proposal(client, model)
    decide(client, run["id"], decision="edit", edits={
        "followups": [{"kind": "domain", "value": "evil-cdn.test", "action": "Block"}]})
    ai = client.get(f"/api/cases/{case_id}").json()["ai_result"]
    assert ai["kind"] == "edited" and [(f["action"], f["applied"]) for f in ai["followups"]] == [("Block", True)]
    model.script = [proposal()]
    second = run_to_end(client, case_id)
    decide(client, second["id"], decision="reject", reason="Not convinced.")
    assert client.get(f"/api/cases/{case_id}").json()["ai_result"]["run"] == run["id"]


def test_the_run_list_shows_the_decision(client, model):
    case_id, run = a_proposal(client, model)
    decide(client, run["id"], decision="reject", reason="Not convinced.")
    listed = client.get(f"/api/cases/{case_id}/ai/runs").json()
    assert listed[0]["decision"]["kind"] == "rejected" and listed[0]["decision"]["reason"] == "Not convinced."


def test_reports_still_build_after_an_accepted_proposal(client, model):
    case_id, run = a_proposal(client, model)
    decide(client, run["id"], decision="accept")
    r = client.post("/api/reports", json={"tenant": "tenant-a", "month": "2026-11"})
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    assert case_id in client.get(f"/api/reports/{rid}/findings").text
    assert client.get(f"/api/reports/{rid}/docx").status_code == 200
    assert client.get(f"/api/reports/{rid}/xlsx").status_code == 200
