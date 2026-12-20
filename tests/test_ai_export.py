"""Export of AI runs and decisions to a pseudonymized JSON Lines file (issue #53).

The model is the scripted FakeModel from conftest; nothing reaches a real gateway."""
import json

from conftest import proposal, tool_use
from test_ai import REAL_VALUES, a_case, alias_of_user, configure, every_tool, run_to_end, sensitive_case
from test_ai_decision import decide

SECRET = "export-test-secret-0123456789"


def export(client, **params) -> tuple[str, list[dict]]:
    r = client.get("/api/ai/runs/export", params=params)
    assert r.status_code == 200, r.text
    assert "attachment" in r.headers["content-disposition"] and ".jsonl" in r.headers["content-disposition"]
    lines = [json.loads(line) for line in r.text.splitlines() if line.strip()]
    assert lines[0]["record"] == "summary"
    return r.text, lines


def runs_of(lines) -> list[dict]:
    return [line for line in lines if line["record"] == "run"]


def test_the_export_carries_no_real_name_address_rule_site_tenant_analyst_or_secret(client, model, monkeypatch):
    from pti import verdicts
    monkeypatch.setattr(verdicts, "analyst", lambda: "analyst-zed")
    assert client.put("/api/settings/pseudonymization", json={"secret": SECRET}).status_code == 200
    configure(client)
    case_id = sensitive_case(client)
    every_tool(model, [proposal(reasoning="See the logs (L-1).")])
    edited = run_to_end(client, case_id)
    assert edited["status"] == "done", edited
    r = decide(client, edited["id"], decision="edit", edits={
        "verdict": "benign",
        "note": "corp\\bob on 10.1.0.20 behind Allow-Engineering-Web at branch-seven opened wiki.corp",
        "followups": [{"kind": "domain", "value": "evil-cdn.test", "action": "No action"}]})
    assert r.status_code == 200, r.text
    model.script = [tool_use(("case_logs", {"limit": 1})), lambda req: proposal(reasoning=alias_of_user(req))]
    rejected = run_to_end(client, case_id)
    assert decide(client, rejected["id"], decision="reject",
                  reason="frank and bob both use 10.2.3.4 on wiki.corp").status_code == 200

    text, lines = export(client, month="2026-12")
    assert len(runs_of(lines)) == 2
    low = text.lower()
    assert "evil-cdn.test" in low and "user-" in low and "net-" in low  # public indicators kept, aliases present
    for value in [*REAL_VALUES, "analyst-zed", SECRET.lower(), "corp\\\\bob"]:
        assert value not in low, value
    run = next(x for x in runs_of(lines) if x["run_id"] == edited["id"])
    assert run["decision"]["kind"] == "edited"
    assert run["decision"]["edits"]["verdict"] == {"from": "tp_resolved", "to": "benign"}
    assert run["decision"]["by"].startswith("analyst-")
    assert run["case"]["entity"].startswith("user-") and run["tenant"].startswith("customer-")


ALIAS = r"(?:user|rule|site)-[0-9a-f]{6}|net-[0-9a-f]{6}\.h-[0-9a-f]{6}|host-[0-9a-f]{6}\.internal"


def test_aliases_in_the_export_are_the_aliases_the_model_saw_in_that_run(client, model):
    import re
    configure(client)
    case_id = sensitive_case(client)
    every_tool(model, [proposal()])
    run = run_to_end(client, case_id)
    seen = set(re.findall(ALIAS, model.sent()))
    assert decide(client, run["id"], decision="edit", edits={
        "note": "corp\\bob on 10.1.0.20 behind Allow-Engineering-Web at branch-seven opened wiki.corp"}).status_code == 200

    _, lines = export(client)
    exported = runs_of(lines)[0]
    note = exported["decision"]["edits"]["note"]["to"]
    in_note = set(re.findall(ALIAS, note))
    assert {a.split("-")[0] for a in in_note} == {"user", "net", "rule", "site", "host"}, note
    assert in_note <= seen, in_note - seen
    assert exported["case"]["entity"] in seen
    assert set(re.findall(ALIAS, json.dumps(exported))) <= seen


def test_filters_by_month_and_model(client, model, clock):
    configure(client)
    case_id = a_case(client)
    clock.now = clock.now.replace(month=11, day=20)
    model.script = [proposal()]
    november = run_to_end(client, case_id, model="model-b")
    clock.now = clock.now.replace(month=12, day=3)
    december = {}
    for name in ("model-a", "model-b", "model-a"):
        model.script = [proposal()]
        december.setdefault(name, []).append(run_to_end(client, case_id, model=name)["id"])

    _, lines = export(client, month="2026-11")
    assert [r["run_id"] for r in runs_of(lines)] == [november["id"]]
    assert lines[0]["filters"] == {"month": "2026-11", "model": None} and lines[0]["runs"] == 1
    _, lines = export(client, model="model-b")
    assert [r["run_id"] for r in runs_of(lines)] == [november["id"], *december["model-b"]]
    _, lines = export(client, month="2026-12", model="model-a")
    assert [r["run_id"] for r in runs_of(lines)] == december["model-a"]
    assert [m["model"] for m in lines[0]["by_model"]] == ["model-a"] and lines[0]["by_model"][0]["runs"] == 2
    _, lines = export(client)
    assert len(runs_of(lines)) == 4
    assert client.get("/api/ai/runs/export", params={"month": "soon"}).status_code == 422


def test_decision_rates_by_model_in_the_export_and_the_usage(client, model):
    from conftest import reply
    configure(client)
    case_id = a_case(client)

    def run(name="model-a", script=None):
        model.script = script or [proposal()]
        return run_to_end(client, case_id, model=name)

    assert decide(client, run()["id"], decision="accept").status_code == 200
    assert decide(client, run()["id"], decision="edit", edits={"verdict": "benign"}).status_code == 200
    assert decide(client, run()["id"], decision="reject", reason="Not convinced.").status_code == 200
    run()  # undecided
    assert run(script=[reply("done")] * 3)["status"] == "failed"  # no proposal: not in the rates
    assert decide(client, run("model-b")["id"], decision="accept").status_code == 200

    _, lines = export(client, month="2026-12")
    by = {m["model"]: m for m in lines[0]["by_model"]}
    a, b = by["model-a"], by["model-b"]
    assert a["runs"] == 5 and a["proposals"] == 4
    assert (a["accepted"], a["edited"], a["rejected"], a["undecided"]) == (1, 1, 1, 1)
    assert (a["accepted_rate"], a["edited_rate"], a["rejected_rate"], a["undecided_rate"]) == (0.25, 0.25, 0.25, 0.25)
    assert b["runs"] == 1 and b["accepted_rate"] == 1.0 and b["rejected_rate"] == 0.0
    kinds = [r["decision"] and r["decision"]["kind"] for r in runs_of(lines)]
    assert kinds == ["accepted", "edited", "rejected", None, None, "accepted"]

    usage = {m["model"]: m for m in client.get("/api/ai/usage").json()["by_model"]}
    assert usage["model-a"]["accepted_rate"] == 0.25 and usage["model-a"]["proposals"] == 4
    assert usage["model-b"]["accepted"] == 1


def test_a_model_without_proposals_has_no_rates(client, model):
    from conftest import reply
    configure(client)
    case_id = a_case(client)
    model.script = [reply("done")] * 3
    run_to_end(client, case_id)
    _, lines = export(client)
    m = lines[0]["by_model"][0]
    assert m["proposals"] == 0 and m["accepted_rate"] is None
    assert client.get("/api/ai/usage").json()["by_model"][0]["accepted_rate"] is None


def test_the_help_page_explains_the_export(client):
    from test_docs import page
    text = page(client, "ai-investigation")
    for words in ("Export runs (pseudonymized)", "JSON Lines", "/api/ai/runs/export", "accepted_rate",
                  "same secret", "proposal"):
        assert words in text, words


def test_the_export_stays_pseudonymized_after_the_logs_are_purged_and_the_case_is_gone(client, model, tmp_path):
    """The export learns what to replace from what the run learned, not from the case and logs as they are now:
    retention deletes raw logs after three months and a case can be merged away."""
    import re

    import duckdb

    from conftest import upload
    from fakelog import Event, to_csv
    configure(client)
    case_id = sensitive_case(client)
    every_tool(model, [proposal()])
    run = run_to_end(client, case_id)
    seen = set(re.findall(ALIAS, model.sent()))
    note = "bob behind Allow-Engineering-Web at branch-seven opened it"
    assert decide(client, run["id"], decision="edit", edits={"note": note}).status_code == 200
    model.script = [tool_use(("case_logs", {"limit": 1})), proposal()]
    failed_note = "bob and frank at branch-seven"
    rejected = run_to_end(client, case_id)
    assert decide(client, rejected["id"], decision="reject", reason=failed_note).status_code == 200

    # a newer import pushes the case's November logs out of the three-month window
    later = [Event(time="2027-03-01 10:00:00 UTC", severity="Medium", threat="generic:other-cdn.test",
                   category="dns-malware", user="corp\\carol", src="10.9.0.9", file_name="other-cdn.test",
                   action="sinkhole")]
    assert upload(client, to_csv(later)).status_code == 200
    assert client.get("/api/search", params={"q": "evil-cdn.test"}).json()["total_logs"] == 0
    text, lines = export(client)
    low = text.lower()
    for value in ("bob", "frank", "branch-seven", "allow-engineering-web", "tenant-a"):
        assert value not in low, value

    # the case row itself is gone (merged into another case)
    other = duckdb.connect(str(tmp_path / "test.duckdb"))
    other.execute("DELETE FROM cases WHERE id = ?", [case_id])
    other.close()
    text, lines = export(client)
    low = text.lower()
    for value in ("bob", "frank", "branch-seven", "allow-engineering-web", "tenant-a"):
        assert value not in low, value
    exported = next(r for r in runs_of(lines) if r["run_id"] == run["id"])
    in_note = set(re.findall(ALIAS, exported["decision"]["edits"]["note"]["to"]))
    assert {a.split("-")[0] for a in in_note} == {"user", "rule", "site"}, in_note
    assert in_note <= seen, in_note - seen
    assert exported["tenant"].startswith("customer-")
    assert "learned" not in exported and "corp" not in json.dumps(exported).lower()


def test_the_export_says_whether_web_search_ran_and_why_not(client, model):
    import anthropic
    import httpx
    from test_ai import a_case, configure, run_to_end
    configure(client)
    case_id = a_case(client)

    def reject_search(kwargs):
        if any(t.get("type", "").startswith("web_search_") for t in kwargs["tools"]):
            response = httpx.Response(400, request=httpx.Request("POST", "https://gateway.test/v1/messages"))
            raise anthropic.BadRequestError("tools.9: unknown tool type", response=response, body=None)
        return proposal()

    model.script = [reject_search, reject_search, reject_search]
    assert run_to_end(client, case_id)["status"] == "done"
    lines = [json.loads(line) for line in client.get("/api/ai/runs/export").text.splitlines()]
    run = lines[1]
    assert run["web_searches"] == 0
    assert len(run["warnings"]) == 1 and "rejected server-side web search" in run["warnings"][0]
