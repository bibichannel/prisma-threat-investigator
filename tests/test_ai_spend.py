"""AI spend guard: a token cap per run, a monthly budget and the usage by model (issue #52).

The model is the scripted FakeModel from conftest and the month comes from the app's test clock."""
import pytest

from conftest import proposal, tool_use, usage
from test_ai import MODELS, a_case, configure, run_to_end, start


def test_a_run_that_reaches_the_token_cap_stops_and_keeps_its_usage(client, model):
    configure(client, token_cap_per_run=5000)
    case_id = a_case(client)
    # 1000 + 100 + 2000 cache write = 3100, then + 500 + 50 + 1500 cache read = 5150 >= 5000
    model.script = [tool_use(("case_summary", {}), use=usage(1000, 100, cw=2000)),
                    tool_use(("iocs", {}), use=usage(500, 50, cr=1500)),
                    proposal()]
    run = run_to_end(client, case_id)
    assert run["status"] == "stopped", run
    assert "Token cap reached" in run["error"] and "5,150" in run["error"] and "5,000" in run["error"]
    assert run["proposal"] is None
    assert run["usage"] == {"input_tokens": 1500, "output_tokens": 150, "cache_write_tokens": 2000,
                            "cache_read_tokens": 1500}
    # 1500 x 3 + 150 x 15 + 2000 x 3 x 1.25 + 1500 x 3 x 0.1, per million tokens
    assert run["cost"] == pytest.approx((4500 + 2250 + 7500 + 450) / 1e6)
    assert len(model.requests) == 2  # no call after the cap


def test_a_proposal_in_the_reply_that_reaches_the_cap_is_kept(client, model):
    configure(client, token_cap_per_run=1000)
    case_id = a_case(client)
    model.script = [proposal(use=usage(900, 200))]
    run = run_to_end(client, case_id)
    assert run["status"] == "done" and run["proposal"]["verdict"] == "tp_resolved"


def test_budget_and_token_cap_have_defaults_and_can_be_changed(client):
    s = client.get("/api/settings/ai").json()
    assert s["monthly_budget_usd"] == 10 and s["token_cap_per_run"] == 60000
    s = configure(client, monthly_budget_usd=25.5, token_cap_per_run=120000)
    assert s["monthly_budget_usd"] == 25.5 and s["token_cap_per_run"] == 120000
    for bad in ({"monthly_budget_usd": -1}, {"token_cap_per_run": 0}, {"token_cap_per_run": "lots"}):
        assert client.put("/api/settings/ai", json=bad).status_code == 422, bad


def test_a_new_run_is_refused_once_this_months_cost_reaches_the_budget(client, model, clock):
    configure(client, monthly_budget_usd=0.01)
    case_id = a_case(client)
    model.script = [proposal(use=usage(1000, 1000))]  # 1000 x 3 + 1000 x 15 = $0.018
    assert run_to_end(client, case_id)["cost"] == pytest.approx(0.018)
    r = start(client, case_id)
    assert r.status_code == 422
    assert "budget" in r.json()["detail"] and "$0.02 of $0.01" in r.json()["detail"]
    assert len(model.requests) == 1
    clock.advance(days=25)  # January: a new month, a new budget
    model.script = [proposal()]
    assert run_to_end(client, case_id)["status"] == "done"


def test_a_raised_budget_lets_runs_start_again(client, model):
    configure(client, monthly_budget_usd=0.01)
    case_id = a_case(client)
    model.script = [proposal(use=usage(1000, 1000))]
    run_to_end(client, case_id)
    assert start(client, case_id).status_code == 422
    configure(client, monthly_budget_usd=1)
    model.script = [proposal()]
    assert run_to_end(client, case_id)["status"] == "done"


def test_the_usage_by_model_totals_the_runs_of_the_month(client, model, clock):
    configure(client)
    case_id = a_case(client)
    clock.now = clock.now.replace(month=11, day=20)  # November: not in December's table
    model.script = [proposal(use=usage(9000, 900))]
    november = run_to_end(client, case_id)
    clock.now = clock.now.replace(month=12, day=3)
    runs = []
    for name, use in (("model-a", usage(1000, 100, cw=2000)), ("model-b", usage(4000, 400, cr=1000)),
                      ("model-a", usage(500, 50, cr=3000))):
        model.script = [proposal(use=use)]
        runs.append(run_to_end(client, case_id, model=name))
    clock.now = clock.now.replace(day=19)

    u = client.get("/api/ai/usage").json()
    assert u["month"] == "2026-12" and u["label"] == "December 2026" and u["current"] is True
    assert u["budget_usd"] == 10 and u["token_cap_per_run"] == 60000
    by = {m["model"]: m for m in u["by_model"]}
    assert by["model-a"]["runs"] == 2 and by["model-b"]["runs"] == 1
    assert by["model-a"]["tokens"] == 1100 + 2000 + 550 + 3000
    assert by["model-b"]["tokens"] == 5400
    assert by["model-a"]["input_tokens"] == 1500 and by["model-a"]["cache_read_tokens"] == 3000
    assert by["model-a"]["cost"] == pytest.approx(runs[0]["cost"] + runs[2]["cost"])
    assert by["model-b"]["cost"] == pytest.approx(runs[1]["cost"])
    assert u["spent_usd"] == pytest.approx(sum(r["cost"] for r in runs))
    assert u["runs"] == 3 and u["over_budget"] is False

    past = client.get("/api/ai/usage", params={"month": "2026-11"}).json()
    assert past["current"] is False and past["runs"] == 1
    assert past["spent_usd"] == pytest.approx(november["cost"])
    assert client.get("/api/ai/usage", params={"month": "soon"}).status_code == 422


def test_the_month_follows_the_local_time_of_the_machine(client, model, clock, monkeypatch):
    import time
    from datetime import datetime, timezone
    monkeypatch.setenv("TZ", "Asia/Ho_Chi_Minh")  # UTC+7, no daylight saving
    time.tzset()
    try:
        configure(client)
        case_id = a_case(client)
        clock.now = datetime(2026, 11, 30, 18, 0, tzinfo=timezone.utc)  # 1 December, 01:00 local
        model.script = [proposal()]
        run_to_end(client, case_id)
        u = client.get("/api/ai/usage").json()
        assert u["month"] == "2026-12" and u["runs"] == 1
        assert client.get("/api/ai/usage", params={"month": "2026-11"}).json()["runs"] == 0
    finally:
        monkeypatch.undo()
        time.tzset()


def test_cache_prices_default_from_the_input_price_unless_entered(client, model):
    own = {"name": "model-c", "input": 2.0, "output": 10.0, "cache_write": 3.0, "cache_read": 0.5}
    s = configure(client, models=[*MODELS, own])
    assert s["models"][2] == own
    assert "cache_write" not in s["models"][0]  # not entered: derived from the input price
    case_id = a_case(client)
    use = usage(1000, 100, cw=2000, cr=4000)
    model.script = [proposal(use=use)]
    derived = run_to_end(client, case_id, model="model-a")
    # 1000 x 3 + 100 x 15 + 2000 x 3 x 1.25 + 4000 x 3 x 0.1
    assert derived["cost"] == pytest.approx((3000 + 1500 + 7500 + 1200) / 1e6)
    model.script = [proposal(use=use)]
    entered = run_to_end(client, case_id, model="model-c")
    # 1000 x 2 + 100 x 10 + 2000 x 3 + 4000 x 0.5
    assert entered["cost"] == pytest.approx((2000 + 1000 + 6000 + 2000) / 1e6)
    blank = client.put("/api/settings/ai", json={"models": [{**own, "cache_write": "", "cache_read": None}]}).json()
    assert blank["models"] == [{"name": "model-c", "input": 2.0, "output": 10.0}]
    bad = client.put("/api/settings/ai", json={"models": [{**own, "cache_read": -1}]})
    assert bad.status_code == 422


def test_the_help_page_explains_the_spend_guard_with_its_defaults(client):
    from pti import ai
    from test_docs import page
    text = page(client, "ai-investigation")
    assert f"{ai.TOKEN_CAP:,} tokens" in text and f"${ai.MONTHLY_BUDGET:.0f}" in text
    for words in ("Token cap per run", "Monthly budget", "input + output + cache write + cache read", "local time"):
        assert words in text, words
