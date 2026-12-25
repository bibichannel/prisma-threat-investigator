"""In-app documentation: served by the API and kept in step with the rules in the code."""
import re
from pathlib import Path

import pytest

from pti import cases, enrich, gaps, retention, sources, verdicts

ROOT = Path(__file__).resolve().parents[1]


def pages(client):
    r = client.get("/api/docs")
    assert r.status_code == 200, r.text
    return r.json()


def page(client, slug):
    r = client.get(f"/api/docs/{slug}")
    assert r.status_code == 200, r.text
    return r.json()["markdown"]


def all_docs(client) -> str:
    return "\n".join(page(client, p["slug"]) for p in pages(client))


def ai_pages(client) -> str:
    return "\n".join(page(client, s) for s in ("ai-investigation", "settings", "data", "ai-reference"))


def heading_ids(markdown: str) -> set[str]:
    """The ids the app gives the headings of a page (slugify in Astryx Markdown)."""
    return {re.sub(r"[^a-z0-9]+", "-", re.sub(r"['\"]", "", h.strip().lower())).strip("-")
            for h in re.findall(r"(?m)^#{1,6} (.+)$", markdown)}


def test_pages_are_listed_in_reading_order_with_titles(client):
    listed = pages(client)
    slugs = [p["slug"] for p in listed]
    assert slugs[0] == "why"
    assert {"why", "workflow", "overview", "case", "closing", "triage-rules", "policy-gaps", "enrichment", "settings", "data",
            "glossary"} <= set(slugs)
    assert all(p["title"] and not p["title"].startswith("#") for p in listed)
    groups = [p["group"] for p in listed]
    assert list(dict.fromkeys(groups)) == ["Get started", "Do the work", "How the tool decides", "Set up and data"]
    assert groups == sorted(groups, key=list(dict.fromkeys(groups)).index)  # the pages of a group are together


def test_a_page_is_markdown_starting_with_its_title(client):
    first = pages(client)[0]
    r = client.get(f"/api/docs/{first['slug']}")
    assert r.json()["title"] == first["title"]
    assert r.json()["markdown"].startswith(f"# {first['title']}")


@pytest.mark.parametrize("slug", ["nope", "..%2Fapp", "WHY"])
def test_unknown_page_is_404(client, slug):
    assert client.get(f"/api/docs/{slug}").status_code == 404


def test_every_policy_gap_rule_is_documented(client):
    text = page(client, "policy-gaps")
    for rule in gaps.RULES:
        gap_id = rule.__name__.split("_")[0].upper()
        assert f"## {gap_id}" in text, f"{gap_id} missing from docs"


def test_tier_thresholds_match_the_code(client):
    text = page(client, "triage-rules")
    for category in sorted(cases.P1_CATEGORIES | cases.P2_CATEGORIES | cases.NOISE_CATEGORIES):
        assert f"`{category}`" in text, f"category {category} missing from docs"
    assert f"{cases.REPEAT_P2} times" in text
    assert f"{verdicts.FP_MAX_SCORE}" in text


def test_every_enrichment_source_and_limit_is_documented(client):
    text = page(client, "enrichment")
    for src in sources.SOURCES:
        assert src.label in text, f"source {src.label} missing from docs"
    assert f"{enrich.JOB_LIMIT}" in text
    assert f"{round(enrich.BACKGROUND_SHARE * 100)}%" in text
    assert f"{enrich.TTL.days} days" in text


def test_tls_verification_setting_is_documented(client):
    text = page(client, "settings")
    for name in ("PTI_TLS_VERIFY", "PTI_CA_BUNDLE", *(f"`{m}`" for m in enrich.TLS_MODES)):
        assert name in text
    assert "## TLS verification" in text


def test_retention_window_is_documented(client):
    assert f"{retention.KEEP_DAYS} days" in all_docs(client)
    text = page(client, "data")
    for months in retention.DAYS:
        assert str(months) in text.split("| Raw logs |")[1].split("\n")[0]


def test_links_to_the_docs_point_at_existing_pages_and_headings(client):
    """Links between pages, and from the app: the "How this works" of each page (help="..."), docsHref() and #docs/ URLs."""
    ids = {p["slug"]: heading_ids(page(client, p["slug"])) for p in pages(client)}
    links = [(p["slug"], *m) for p in pages(client)
             for m in re.findall(r"\]\(#docs/([a-z0-9-]+)(?:/([a-z0-9-]+))?\)", page(client, p["slug"]))]
    app = 0
    for f in sorted((ROOT / "frontend" / "src").glob("*.tsx")):
        found = re.findall(r"""(?:help="|#docs/|docsHref\(')([a-z0-9-]+)(?:(?:/|', ')([a-z0-9-]+))?["']""", f.read_text(encoding="utf-8"))
        links += [(f.name, *m) for m in found]
        app += len(found)
    assert app >= 11, app
    for where, slug, heading in links:
        assert slug in ids, f"{where} links to missing page {slug}"
        assert not heading or heading in ids[slug], f"{where} links to missing heading {slug}/{heading}"


def test_links_from_the_readme_and_agent_docs_point_at_existing_files():
    for f in (ROOT / "README.md", ROOT / "CLAUDE.md", *(ROOT / "docs").rglob("*.md")):
        for target in re.findall(r"backend/pti/docs/[\w-]+\.md", f.read_text(encoding="utf-8")):
            assert (ROOT / target).is_file(), f"{f.name} points at missing {target}"


def test_every_verdict_is_documented_with_a_closing_guide(client):
    labels = {"tp_resolved": "TP resolved", "benign": "Benign", "false_positive": "False positive",
              "risk_accepted": "Risk accepted"}
    assert set(labels) == set(verdicts.VERDICTS)
    text = page(client, "closing")
    for status, label in labels.items():
        assert f"| {label} |" in text, f"verdict {status} missing from the status table"
    assert "## How to close a case" in text
    assert "Benign" in page(client, "glossary")


def test_every_follow_up_action_is_documented(client):
    from pti import followup
    text = page(client, "closing")
    assert "## Follow-up actions" in text
    for action in followup.ACTIONS:
        assert f"**{action}**" in text, action


def test_pseudonymization_alias_form_and_secret_are_documented(client):
    from pti import anonymize
    text = page(client, "data")
    assert "net-" in text and ".h-" in text and "/24" in text and "/64" in text
    assert "internal-" not in text                                    # the old alias form is gone
    assert "Pseudonymization secret" in text and f"{anonymize.MIN_SECRET} characters" in text


def test_ai_investigation_page_explains_what_is_sent_and_the_limits(client):
    from pti import ai
    text = ai_pages(client)
    for tool in ai.TOOLS:
        assert f"`{tool['name']}`" in text, tool["name"]
    for var in ("ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"):
        assert var in text
    assert f"{ai.MAX_STEPS} model calls" in text
    assert f"{ai.CACHE_WRITE}×" in text and f"{ai.CACHE_READ}×" in text
    assert "## What an AI investigation sends" in text and "## What the agent cannot do" in text
    assert "untrusted" in text


def test_ai_investigation_page_explains_web_search_providers_and_the_gateway_search_limit(client):
    from pti import ai, outside
    text = ai_pages(client)
    for provider in outside.WEB_SEARCH:
        assert f"`{provider}`" in text, provider
    assert "## Outside knowledge" in text
    assert f"{ai.MAX_SEARCHES} searches" in text and "pti[search]" in text


def test_ai_investigation_page_explains_the_gateway_search_model_and_its_test(client):
    from pti import ai
    text = ai_pages(client)
    assert "**Search model**" in text and "**Test web search**" in text
    assert all(f"`{t}`" in text for t in ai.SEARCH_TOOL_TYPES)
    assert "No search result came back" in text and "search model's prices" in text


def test_the_ai_page_documents_custom_gateway_headers(client):
    text = ai_pages(client)
    assert "ANTHROPIC_CUSTOM_HEADERS" in text and "Custom headers" in text


def test_the_ai_page_documents_the_claude_code_settings_fallback(client):
    text = ai_pages(client)
    assert "~/.claude/settings.json" in text and "PTI_CLAUDE_SETTINGS" in text and "NODE_TLS_REJECT_UNAUTHORIZED" in text


def test_every_settings_card_is_in_the_page_guide(client):
    src = ROOT / "frontend" / "src"
    cards = [h for f in ("Settings.tsx", "Ai.tsx", "Allowlist.tsx")
             for h in re.findall(r"<Heading [^>]*accessibilityLevel=\{2\}>([^<{(]+)", (src / f).read_text(encoding="utf-8"))]
    assert len(cards) >= 8, cards
    settings = page(client, "settings").split("\n## Settings\n")[1].split("\n## ")[0]
    for card in cards:
        assert f"**{card.strip()}**" in settings, f"Settings card {card.strip()} missing from the page guide"


def test_documented_limits_of_search_and_insights_after_retention(client):
    """What the page guide says about cases and months whose raw logs were deleted is what the tool does."""
    from conftest import upload
    from fakelog import Event, to_csv

    def seen(month, user):
        return Event(time=f"2026-{month:02d}-28 10:00:00 UTC", severity="Medium", threat="generic:evil-cdn.test",
                     category="dns-malware", user=user, file_name="evil-cdn.test", action="sinkhole")
    upload(client, to_csv([seen(6, "corp\\old")]))
    [old] = client.get("/api/cases", params={"tenant": "tenant-a"}).json()
    upload(client, to_csv([seen(m, "corp\\new") for m in (7, 8, 9, 10, 11)]))
    text = " ".join((page(client, "case") + page(client, "insights-reports")).split())
    for q in (old["id"], "corp\\old"):
        assert [c["id"] for c in client.get("/api/search", params={"q": q}).json()["cases"]] == [old["id"]]
        groups = client.get("/api/queue", params={"tenant": "tenant-a", "q": q}).json()
        assert [c["id"] for g in groups for c in g["cases"]] == [old["id"]]
    assert "A case whose logs have all been deleted is still found by its case id, user/host or threat name" in text
    months = [m["month"] for m in client.get(
        "/api/months", params={"tenant": "tenant-a", "month": "2026-11", "months": 12}).json()["months"]]
    assert months == ["2026-08", "2026-09", "2026-10", "2026-11"]      # June and July are gone
    assert f"it covers only the logs still kept: {retention.KEEP_DAYS} days unless Settings says longer" in text


def test_the_help_page_explains_investigating_several_cases_with_the_real_limit(client):
    from pti import ai_batch
    text = page(client, "ai-investigation")
    assert "several-cases-at-once" in heading_ids(text)
    assert f"{ai_batch.AT_ONCE} cases at a time" in text
