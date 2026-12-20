"""The AI proposal is short and readable (issues #66, #71): a summary paragraph and key-point bullets, plain sentences, no dashes, log IDs, case IDs or
verdict codes in the text, and follow-ups only for indicators that need a next action.

The model is the scripted FakeModel from conftest."""
import dataclasses

from conftest import proposal
from fakelog import malware_dns
from test_ai import a_case, configure, run_to_end
from test_ai_outside import tool_result

SUMMARY = "On Nov 4 the host looked up evil-cdn.test three times and DNS Security sinkholed every lookup."
KEY_POINTS = "- VirusTotal flags it on 6 of 92 engines.\n- Run an EDR scan to find the process."
BULLETS = f"{SUMMARY}\n\n{KEY_POINTS}"  # a valid reasoning


def submitted(client, model, *first, case_id=None) -> tuple[dict, list[dict]]:
    """Run with the given proposals in order (the last one valid); return the run and the error texts sent back."""
    configure(client, web_search="none")
    run = run_to_end(client, case_id or a_case(client))
    errors = []
    for req in model.requests:
        for m in req["messages"]:
            if m["role"] == "user":
                errors += [r["content"] for r in m["content"]
                           if r.get("type") == "tool_result" and r.get("is_error")]
    return run, sorted(set(errors), key=errors.index)


def test_a_missing_or_long_summary_and_a_wrong_bullet_count_are_refused_and_the_model_resubmits(client, model):
    long_summary = "The domain was sinkholed and " + "the evidence points the same way and " * 12 + "it is contained."
    five = "\n".join(f"- Point {i}." for i in range(5))
    model.script = [proposal(reasoning=KEY_POINTS), proposal(reasoning=f"{long_summary}\n\n{KEY_POINTS}"),
                    proposal(reasoning=f"{SUMMARY}\n\n{five}"), proposal(reasoning=SUMMARY),
                    proposal(reasoning=BULLETS)]
    run, errors = submitted(client, model)
    assert run["status"] == "done", run
    assert run["proposal"]["reasoning"] == BULLETS
    assert len(errors) == 4
    assert "summary paragraph" in errors[0] and "too long" in errors[1]
    assert "5 key-point bullets" in errors[2] and "0 key-point bullets" in errors[3]


def test_a_too_long_bullet_is_refused(client, model):
    model.script = [proposal(reasoning=f"{SUMMARY}\n\n- {'x' * 170}.\n- Short."), proposal(reasoning=BULLETS)]
    run, errors = submitted(client, model)
    assert len(errors) == 1 and "bullet is too long" in errors[0]


def test_a_label_and_list_bullet_is_refused(client, model):
    model.script = [proposal(reasoning=f"{SUMMARY}\n\n- Intel is weak: VirusTotal 1/92, no OTX pulses.\n- Sinkholed."),
                    proposal(reasoning=BULLETS)]
    run, errors = submitted(client, model)
    assert run["proposal"]["reasoning"] == BULLETS
    assert len(errors) == 1 and "plain sentences" in errors[0]


def test_case_ids_and_leaked_tool_markup_are_refused(client, model):
    model.script = [proposal(reasoning=f"Same as CASE-000061 and CASE-000097.\n\n{KEY_POINTS}"),
                    proposal(reasoning=f'{BULLETS}",\n<parameter name="priority">P2'),
                    proposal(reasoning=BULLETS)]
    run, errors = submitted(client, model)
    assert run["status"] == "done" and run["proposal"]["reasoning"] == BULLETS
    assert len(errors) == 2
    assert "indicators" in errors[0] and "markup" in errors[1]


def test_dashes_verdict_codes_and_log_ids_are_cleaned_and_markers_become_dashes(client, model):
    model.script = [proposal(
        reasoning="Three lookups were sinkholed (L-3e813b96, L-823766f5) \u2014 no connection.\n\n"
                  "\u2022 Earlier cases were closed as tp_resolved, not false_positive, on 2025\u20132026 data.\n"
                  "* Scan the host.",
        followups=[{"kind": "host", "value": "laptop-17", "action": "Investigate",
                    "why": "Find the process \u2014 see L-3e813b96."}],
        open_questions=["Which page \u2013 or app \u2013 loads it?"])]
    run, errors = submitted(client, model)
    p = run["proposal"]
    assert errors == []
    assert p["reasoning"] == ("Three lookups were sinkholed, no connection.\n\n"
                              "- Earlier cases were closed as true positive, not false positive, on 2025-2026 data.\n"
                              "- Scan the host.")
    assert p["followups"][0]["why"] == "Find the process, see the logs."
    assert p["open_questions"] == ["Which page, or app, loads it?"]
    assert run["proposal_sent"]["reasoning"] == p["reasoning"]


def test_only_followups_that_need_a_next_action_are_kept(client, model):
    followups = [{"kind": "domain", "value": "evil-cdn.test", "action": "Block", "why": "Known bad."},
                 {"kind": "host", "value": "laptop-17", "action": "Clean host", "why": "Scan it."},
                 {"kind": "user", "value": "someone", "action": "No action", "why": "Nothing to do."}]
    model.script = [proposal(reasoning=BULLETS, followups=followups)]
    run, _ = submitted(client, model)  # every log of evil-cdn.test was sinkholed: blocking it changes nothing
    assert [(f["value"], f["action"]) for f in run["proposal"]["followups"]] == [("laptop-17", "Clean host")]


def test_block_stays_for_an_indicator_the_firewall_let_through(client, model):
    allowed = [dataclasses.replace(e, action="alert") for e in malware_dns()]
    case_id = a_case(client, allowed)
    model.script = [proposal(reasoning=BULLETS, followups=[
        {"kind": "domain", "value": "evil-cdn.test", "action": "Block", "why": "Allowed three times."}])]
    run, _ = submitted(client, model, case_id=case_id)
    assert [(f["value"], f["action"]) for f in run["proposal"]["followups"]] == [("evil-cdn.test", "Block")]


def test_the_system_prompt_asks_for_short_plain_bullets(client, model):
    model.script = [proposal(reasoning=BULLETS)]
    submitted(client, model)
    system = model.requests[0]["system"][0]["text"]
    assert "2 to 4 key-point bullets" in system and "summary paragraph" in system and "dash" in system and "Do not cite log IDs" in system


def test_cleaning_keeps_ips_numbers_file_extensions_and_tlds(client, model):
    model.script = [proposal(reasoning="192.0.2.5 was contacted 3 times.\n\n- 10 lookups fetched a .js loader from a "
                                       ".top domain.\n1. Numbered lists lose only their marker.")]
    run, errors = submitted(client, model)
    assert errors == []
    assert run["proposal"]["reasoning"] == ("192.0.2.5 was contacted 3 times.\n\n"
                                            "- 10 lookups fetched a .js loader from a .top domain.\n"
                                            "- Numbered lists lose only their marker.")


def test_reasoning_left_empty_by_cleaning_is_refused(client, model):
    model.script = [proposal(reasoning="(L-3e813b96)\n\n- (L-1)\n- (L-2)", open_questions=["(L-3e813b96)", "Which app?"]),
                    proposal(reasoning=BULLETS, open_questions=["(L-3e813b96)", "Which app?"])]
    run, errors = submitted(client, model)
    assert len(errors) == 1 and "summary paragraph" in errors[0] and "0 key-point bullets" in errors[0]
    assert run["proposal"]["open_questions"] == ["Which app?"]


def test_no_action_stays_when_it_overrides_another_suggested_action(client, model):
    case_id = a_case(client)
    row = client.get(f"/api/cases/{case_id}").json()["followup"]["rows"][0]
    assert row["action"] != "No action"
    model.script = [proposal(reasoning=BULLETS, followups=[
        {"kind": "domain", "value": row["target"], "action": "No action", "why": "Harmless CDN."}])]
    run, _ = submitted(client, model, case_id=case_id)
    assert [(f["value"], f["action"]) for f in run["proposal"]["followups"]] == [(row["target"], "No action")]


def test_a_label_and_list_summary_is_refused_and_bold_or_wildcards_are_not_bullets(client, model):
    model.script = [proposal(reasoning=f"Intel is weak: VirusTotal 1/92, no OTX pulses.\n\n{KEY_POINTS}"),
                    proposal(reasoning=f"**On Nov 4** the host queried *.evil-cdn.test and was sinkholed.\n\n{KEY_POINTS}")]
    run, errors = submitted(client, model)
    assert len(errors) == 1 and "plain sentences" in errors[0]
    assert run["proposal"]["reasoning"].startswith("**On Nov 4** the host queried *.evil-cdn.test")
