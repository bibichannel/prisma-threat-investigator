"""Several cases investigated at once, and their proposals decided together (issue #131).

The model is the scripted FakeModel from conftest; nothing reaches a real gateway."""
import threading
import time
from dataclasses import replace

import pytest

from conftest import proposal, reply, upload, usage
from fakelog import malware_dns, to_csv
from test_ai import configure, start

FP = {"verdict": "false_positive", "followups": []}


def some_cases(client, n, same=False) -> list[str]:
    """n open cases of tenant-a, each user with an own domain and threat, or (`same`) all with the same ones.
    Returned in the order of the users."""
    events = []
    for i in range(n):
        own = malware_dns(user=f"corp\\user{i}")
        events += own if same else [replace(e, threat=f"generic:site-{i}.test", file_name=f"site-{i}.test") for e in own]
    assert upload(client, to_csv(events)).status_code == 200
    ids = {c["entity"]: c["id"] for c in client.get("/api/cases", params={"tenant": "tenant-a"}).json()}
    return [ids[f"corp\\user{i}"] for i in range(n)]


def start_batch(client, ids, **body):
    return client.post("/api/ai/batches", json={"case_ids": ids, "model": "model-a", **body})


def preview(client, ids, **body) -> dict:
    r = client.post("/api/ai/batches/preview", json={"case_ids": ids, "model": "model-a", **body})
    assert r.status_code == 200, r.text
    return r.json()


def batch(client, tenant="tenant-a"):
    return client.get("/api/ai/batches/latest", params={"tenant": tenant}).json()


def until(check, tries=500):
    for _ in range(tries):
        out = check()
        if out:
            return out
        time.sleep(0.02)
    raise AssertionError("it never happened")


def finished(client) -> dict:
    return until(lambda: (lambda b: b if b and not b["active"] else None)(batch(client)))


def proposals(client) -> list[dict]:
    return client.get("/api/ai/proposals", params={"tenant": "tenant-a"}).json()


def accept(client, runs) -> dict:
    r = client.post("/api/ai/proposals/accept", json={"runs": runs})
    assert r.status_code == 200, r.text
    return r.json()


def status(client, case_id) -> str:
    return client.get(f"/api/cases/{case_id}").json()["status"]


class Gate:
    """Model replies that wait until the test lets them go; counts how many wait at the same time."""

    def __init__(self):
        self.open, self.lock, self.now, self.most = threading.Event(), threading.Lock(), 0, 0

    def __call__(self, _request):
        with self.lock:
            self.now += 1
            self.most = max(self.most, self.now)
        assert self.open.wait(10)
        with self.lock:
            self.now -= 1
        return proposal(**FP)


@pytest.fixture
def gate():
    g = Gate()
    yield g
    g.open.set()


def test_every_case_of_a_batch_ends_with_a_proposal_and_no_case_changes(client, model):
    configure(client)
    ids = some_cases(client, 3)
    model.script = [proposal(**FP)] * 3
    r = start_batch(client, ids)
    assert r.status_code == 202, r.text
    b = finished(client)
    assert (b["total"], b["done"], b["failed"], b["waiting"], b["skipped"]) == (3, 3, 0, 0, 0)
    assert b["cost"] == pytest.approx(3 * (100 * 3 + 20 * 15) / 1e6)
    assert {p["case_id"] for p in proposals(client)} == set(ids)
    assert [status(client, i) for i in ids] == ["new"] * 3


def test_two_cases_run_at_once_and_the_others_wait(client, model, gate):
    configure(client)
    ids = some_cases(client, 5)
    model.script = [gate] * 5
    start_batch(client, ids)
    until(lambda: gate.now == 2)
    b = batch(client)
    assert (b["running"], b["waiting"], b["active"]) == (2, 3, True)
    waiting = [i for i in ids if any(r["status"] == "waiting" for r in client.get(f"/api/cases/{i}/ai/runs").json())]
    assert len(waiting) == 3
    r = start(client, waiting[0])  # by hand, while it waits
    assert r.status_code == 422 and "waits" in r.json()["detail"]
    gate.open.set()
    assert finished(client)["done"] == 5
    assert gate.most == 2


def test_the_waiting_cases_can_be_cancelled(client, model, gate):
    configure(client)
    ids = some_cases(client, 4)
    model.script = [gate] * 4
    b = start_batch(client, ids).json()
    until(lambda: gate.now == 2)
    assert client.post(f"/api/ai/batches/{b['id']}/cancel").json()["waiting"] == 0
    gate.open.set()
    b = finished(client)
    assert (b["done"], b["skipped"]) == (2, 2)
    assert [p["reason"] for p in b["problems"]] == ["Cancelled by the analyst before it started."] * 2
    assert sum(len(client.get(f"/api/cases/{i}/ai/runs").json()) for i in ids) == 2  # one never started is no run
    assert client.get("/api/ai/usage").json()["runs"] == 2
    export = client.get("/api/ai/runs/export").text.strip().split("\n")
    assert len(export) == 3  # the summary and two runs


def test_one_waiting_case_can_be_cancelled_from_its_own_page(client, model, gate):
    configure(client)
    ids = some_cases(client, 3)
    model.script = [gate] * 3
    start_batch(client, ids)
    until(lambda: gate.now == 2)
    run = next(r for i in ids for r in client.get(f"/api/cases/{i}/ai/runs").json() if r["status"] == "waiting")
    assert client.post(f"/api/ai/runs/{run['id']}/cancel").json()["status"] == "skipped"
    gate.open.set()
    assert finished(client)["skipped"] == 1


def test_a_failed_run_does_not_stop_the_others(client, model):
    configure(client)
    ids = some_cases(client, 3)

    def refuse(_request):
        raise RuntimeError("gateway hiccup")
    model.script = [refuse, proposal(**FP), proposal(**FP)]
    start_batch(client, ids)
    b = finished(client)
    assert (b["done"], b["failed"]) == (2, 1)
    assert "gateway hiccup" in b["problems"][0]["reason"] and b["problems"][0]["case_id"] in ids


def test_no_waiting_case_starts_once_the_budget_is_used_up(client, model):
    configure(client, monthly_budget_usd=0.02)
    ids = some_cases(client, 5)
    model.script = [proposal(use=usage(1000, 1000), **FP)] * 5  # $0.018 each: over budget after two
    start_batch(client, ids)
    b = finished(client)
    assert b["done"] + b["skipped"] == 5 and 2 <= b["done"] <= 3  # at most the ones going when it ran out
    assert all("budget" in p["reason"] for p in b["problems"])
    assert start_batch(client, ids).status_code == 422


def test_a_case_closed_while_it_waits_is_not_investigated(client, model, gate):
    configure(client)
    ids = some_cases(client, 3)
    model.script = [gate] * 3
    start_batch(client, ids)
    until(lambda: gate.now == 2)
    last = next(i for i in ids if any(r["status"] == "waiting" for r in client.get(f"/api/cases/{i}/ai/runs").json()))
    client.post(f"/api/cases/{last}/status", json={"status": "benign", "note": "Known."})
    gate.open.set()
    b = finished(client)
    assert b["done"] == 2 and b["problems"] == [{"case_id": last, "status": "skipped",
                                                 "reason": "The case has a verdict."}]


def test_a_second_selection_joins_the_batch_that_is_going(client, model, gate):
    configure(client)
    ids = some_cases(client, 4)
    model.script = [gate] * 4
    first = start_batch(client, ids[:3]).json()
    until(lambda: gate.now == 2)
    second = start_batch(client, ids[2:]).json()  # one of them already waits
    assert second["id"] == first["id"] and second["total"] == 4
    gate.open.set()
    assert finished(client)["done"] == 4


def test_waiting_cases_do_not_start_after_a_restart(tmp_path, http_factory, model, gate):
    from fastapi.testclient import TestClient

    from pti.app import create_app
    path = tmp_path / "restart.duckdb"
    with TestClient(create_app(db_path=path, http_factory=http_factory, llm_factory=model)) as c:
        configure(c)
        ids = some_cases(c, 4)
        model.script = [gate] * 4
        start_batch(c, ids)
        until(lambda: gate.now == 2)
        threading.Timer(0.3, gate.open.set).start()  # lets the two running ones end during the shutdown
    asked = len(model.requests)
    assert asked == 2
    with TestClient(create_app(db_path=path, http_factory=http_factory, llm_factory=model)) as c:
        b = batch(c)
        assert not b["active"] and b["skipped"] == 2
        assert "The tool stopped before this case was investigated." in {p["reason"] for p in b["problems"]}
        assert len(model.requests) == asked


def test_near_identical_cases_are_represented_by_one_unless_included(client, model):
    configure(client)
    ids = some_cases(client, 3, same=True)
    p = preview(client, ids)
    assert len(p["investigate"]) == 1
    rep = p["investigate"][0]
    assert {(s["case_id"], s["like"]) for s in p["similar"]} == {(i, rep) for i in ids if i != rep}
    p = preview(client, ids, include_similar=True)
    assert set(p["investigate"]) == set(ids) and p["similar"] == []
    model.script = [proposal(**FP)]
    start_batch(client, ids)
    assert finished(client)["total"] == 1
    # accepting the one that ran offers the others for closing
    accept(client, [proposals(client)[0]["id"]])
    likes = client.get("/api/lookalikes", params={"tenant": "tenant-a"}).json()
    assert {x["case_id"] for x in likes} == set(ids) - {rep}
    # with a note about the case itself: the AI's reasoning tells the story of the one it investigated
    for x in likes:
        assert x["like"]["close_note"] == (f"Same as {rep}, shares evil-cdn.test, same threat. This case: 3 logs "
                                           f"(sinkhole). Not investigated by itself, the reasoning is in {rep}.")


def test_the_preview_names_what_is_left_out_and_estimates_the_cost(client, model):
    configure(client)
    ids = some_cases(client, 4)
    p = preview(client, ids)
    assert p["estimate"] is None and p["investigate"] and p["left_out"] == []
    model.script = [proposal(use=usage(1000, 1000), **FP)]
    start_batch(client, ids[:1])
    finished(client)
    client.post(f"/api/cases/{ids[1]}/status", json={"status": "benign", "note": "Known."})
    p = preview(client, ids)
    assert set(p["investigate"]) == set(ids[2:])
    assert {x["case_id"]: x["reason"] for x in p["left_out"]} == {
        ids[0]: "A proposal waits for your decision.", ids[1]: "The case has a verdict."}
    assert p["estimate"] == {"cost": pytest.approx(0.036), "runs": 1}
    assert p["budget_left"] == pytest.approx(10 - 0.018)


def test_a_batch_needs_a_known_model_a_gateway_and_a_case_to_investigate(client, model, monkeypatch):
    configure(client)
    ids = some_cases(client, 1)
    assert start_batch(client, ids, model="nope").status_code == 422
    assert start_batch(client, []).status_code == 422
    client.post(f"/api/cases/{ids[0]}/status", json={"status": "benign", "note": "Known."})
    assert start_batch(client, ids).status_code == 422
    assert batch(client) is None and model.requests == []


def test_only_the_newest_proposal_of_an_open_case_waits_for_a_decision(client, model):
    configure(client)
    a, b = some_cases(client, 2)
    model.script = [proposal(**FP), proposal(**FP)]
    start_batch(client, [a, b])
    finished(client)
    old = next(p["id"] for p in proposals(client) if p["case_id"] == a)
    model.script = [reply("no")] * 3
    failed = start(client, a).json()["id"]
    until(lambda: client.get(f"/api/ai/runs/{failed}").json()["status"] == "failed")
    assert old in {p["id"] for p in proposals(client)}  # a later run without a proposal hides nothing
    model.script = [proposal(verdict="tp_resolved")]
    new = start(client, a).json()["id"]
    until(lambda: client.get(f"/api/ai/runs/{new}").json()["status"] == "done")
    assert {p["id"] for p in proposals(client) if p["case_id"] == a} == {new}
    groups = client.get("/api/queue", params={"tenant": "tenant-a", "ai_proposal": "true"}).json()
    assert {c["id"] for g in groups for c in g["cases"]} == {a, b}
    client.post(f"/api/ai/runs/{new}/decision", json={"decision": "reject", "reason": "Not convinced."})
    client.post(f"/api/cases/{b}/status", json={"status": "benign", "note": "Known."})
    assert proposals(client) == []
    assert client.get("/api/queue", params={"tenant": "tenant-a", "ai_proposal": "true"}).json() == []


def test_not_a_threat_proposals_are_accepted_together_and_nothing_else(client, model):
    configure(client)
    ids = some_cases(client, 5)
    for i, verdict in zip(ids, ["false_positive", "benign", "tp_resolved", "risk_accepted", "false_positive"]):
        model.script = [proposal(verdict=verdict, followups=[])]
        start_batch(client, [i])
        finished(client)
    client.post(f"/api/cases/{ids[4]}/status", json={"note": "The user called back."})
    found = {p["case_id"]: p for p in proposals(client)}
    assert [found[i]["accept_together"] for i in ids] == [True, True, False, False, False]
    out = accept(client, [found[i]["id"] for i in ids])
    assert out["accepted"] == [found[ids[0]]["id"], found[ids[1]]["id"]]
    assert [s["case_id"] for s in out["skipped"]] == ids[2:] and all(s["reason"] for s in out["skipped"])
    assert [status(client, i) for i in ids] == ["false_positive", "benign", "new", "new", "new"]
    event = client.get(f"/api/cases/{ids[0]}").json()["events"][-1]
    assert event["ai_run"] == found[ids[0]]["id"]
    assert len(proposals(client)) == 3


def test_two_lookups_at_once_keep_to_a_sources_pacing(tmp_path, http_factory):
    """Two investigations share one free-tier pace: they never ask the same source closer together than allowed."""
    from pti import db, enrich, sources
    src = replace(next(s for s in sources.SOURCES if s.min_interval), min_interval=0.2)
    e = enrich.Enricher(db.connect(tmp_path / "pace.duckdb"), http_factory=http_factory)
    threads = [threading.Thread(target=e.wait_turn, args=(src,)) for _ in range(3)]
    began = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert time.monotonic() - began >= 0.4


def test_a_case_with_new_logs_is_not_accepted_together(client, model):
    configure(client)
    a, b = some_cases(client, 2)
    model.script = [proposal(**FP)] * 2
    start_batch(client, [a, b])
    finished(client)
    upload(client, to_csv([replace(e, threat="generic:site-0.test", file_name="site-0.test")
                           for e in malware_dns(user="corp\\user0", day=9)]))
    found = {p["case_id"]: p for p in proposals(client)}
    assert (found[a]["accept_together"], found[b]["accept_together"]) == (False, True)
    out = accept(client, [found[a]["id"], found[b]["id"]])
    assert out["accepted"] == [found[b]["id"]] and "New logs" in out["skipped"][0]["reason"]
    assert status(client, a) == "new"


def test_a_case_that_looks_like_a_confirmed_threat_now_is_not_accepted_together(client, model):
    configure(client)
    a, b = some_cases(client, 2, same=True)
    model.script = [proposal(**FP)]
    start_batch(client, [a])
    finished(client)
    assert proposals(client)[0]["accept_together"] is True
    client.post(f"/api/cases/{b}/status", json={"status": "tp_resolved", "note": "Infected."})
    assert proposals(client)[0]["accept_together"] is False


def test_an_older_proposal_is_not_accepted_once_there_is_a_newer_one(client, model):
    configure(client)
    a = some_cases(client, 1)[0]
    model.script = [proposal(**FP)]
    start_batch(client, [a])
    finished(client)
    old = proposals(client)[0]["id"]
    model.script = [proposal(verdict="tp_resolved")]
    new = start(client, a).json()["id"]
    until(lambda: client.get(f"/api/ai/runs/{new}").json()["status"] == "done")
    out = accept(client, [old])
    assert out["accepted"] == [] and "newer" in out["skipped"][0]["reason"]
    assert status(client, a) == "new"


def test_a_run_whose_end_cannot_be_saved_fails_and_frees_its_place(client, model, monkeypatch):
    from pti import ai
    configure(client)
    ids = some_cases(client, 3)

    def broken(*_args):
        raise RuntimeError("write conflict")
    monkeypatch.setattr(ai, "cost", broken)  # every save of a run raises
    start_batch(client, ids)
    b = finished(client)
    assert b["failed"] == 3 and "could not be saved" in b["problems"][0]["reason"]
