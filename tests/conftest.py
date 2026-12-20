import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

from pti.app import create_app


class FakeWeb:
    """Stands in for every threat-intel site: canned answers by URL prefix, 404 for the rest.
    Tests never reach the real internet."""

    def __init__(self):
        self.routes: list[tuple[str, int, object]] = []
        self.calls: list[httpx.Request] = []
        self.tls_error: str | None = None  # set to make every request fail the TLS handshake

    def on(self, url_prefix: str, body: object = None, status: int = 200):
        self.routes.insert(0, (url_prefix, status, body))

    def hosts(self) -> list[str]:
        return [r.url.host for r in self.calls]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if self.tls_error:
            raise httpx.ConnectError(self.tls_error, request=request)
        for prefix, status, body in self.routes:
            if str(request.url).startswith(prefix):
                return httpx.Response(status, content=json.dumps(body or {}).encode(),
                                      headers={"content-type": "application/json"})
        return httpx.Response(404, json={"detail": "not found"})


class Clock:
    """Controllable wall clock for cache expiry and domain age."""

    def __init__(self):
        self.now = datetime(2026, 12, 12, tzinfo=timezone.utc)

    def advance(self, **delta):
        self.now += timedelta(**delta)

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture(autouse=True)
def no_claude_code_settings(tmp_path, monkeypatch):
    """Tests never read the developer's own ~/.claude/settings.json (the AI gateway fallback, #62)."""
    monkeypatch.setenv("PTI_CLAUDE_SETTINGS", str(tmp_path / "no-claude-settings.json"))


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def web():
    return FakeWeb()


@pytest.fixture
def sleeps():
    """Seconds the background enrichment run asked to wait (no real waiting in tests)."""
    return []


@pytest.fixture
def tls_clients():
    """The `verify` value of every HTTP client the app built, oldest first."""
    return []


@pytest.fixture
def http_factory(web, tls_clients):
    def build(verify):
        tls_clients.append(verify)
        return httpx.Client(transport=httpx.MockTransport(web))
    return build


class FakeModel:
    """Stands in for the AI gateway: replies from a script, in the shape of the Anthropic SDK's Message objects, and
    records every request (and the client settings) so tests can inspect what would have left the machine.

    A script entry is a reply dict (see `tool_use`, `proposal`, `reply`) or a callable taking the request kwargs and
    returning one (e.g. to block until a test releases it)."""

    def __init__(self):
        self.script: list = []
        self.requests: list[dict] = []
        self.clients: list[dict] = []
        self.error: Exception | None = None  # raised by every request when set

    def __call__(self, **config):  # the llm_factory
        self.clients.append(config)
        return self

    @property
    def messages(self):
        return self

    def create(self, **kwargs):
        from anthropic.types import Message
        self.requests.append(json.loads(json.dumps(kwargs, default=lambda o: o.model_dump())))
        if self.error:
            raise self.error
        if not self.script:
            raise AssertionError("the fake model ran out of scripted replies")
        step = self.script.pop(0)
        body = step(kwargs) if callable(step) else step
        return Message.model_validate({"id": f"msg_{len(self.requests)}", "type": "message", "role": "assistant",
                                       "model": kwargs["model"], "stop_sequence": None, **body})

    def sent(self) -> str:
        """Everything sent to the model, as one JSON string."""
        return json.dumps(self.requests, ensure_ascii=False)


def usage(i=100, o=20, cw=0, cr=0) -> dict:
    return {"input_tokens": i, "output_tokens": o, "cache_creation_input_tokens": cw, "cache_read_input_tokens": cr}


def tool_use(*calls: tuple[str, dict], use: dict | None = None) -> dict:
    """A model turn calling tools: tool_use(("case_logs", {"limit": 10}), ("iocs", {}))."""
    return {"content": [{"type": "tool_use", "id": f"tu_{name}_{i}", "name": name, "input": args}
                        for i, (name, args) in enumerate(calls)],
            "stop_reason": "tool_use", "usage": use or usage()}


def reply(text: str, stop_reason="end_turn", use: dict | None = None) -> dict:
    return {"content": [{"type": "text", "text": text}], "stop_reason": stop_reason, "usage": use or usage()}


def search_reply(query: str, results: list[tuple] | None = None, answer: str = "", error_code: str | None = None,
                 use: dict | None = None, searched: bool = True) -> dict:
    """The search model's reply to one gateway web search request, built with the SDK's own types: the
    server_tool_use block and its web_search_tool_result (results as (title, url) or (title, url, page_age), or an
    error object), then the model's short answer. searched=False: the model answered without searching."""
    from anthropic.types import (ServerToolUseBlock, WebSearchResultBlock, WebSearchToolResultBlock,
                                 WebSearchToolResultErrorObject)
    content = (WebSearchToolResultErrorObject(type="web_search_tool_result_error", error_code=error_code)
               if error_code else [WebSearchResultBlock(type="web_search_result", title=r[0], url=r[1],
                                                        encrypted_content=f"enc-{i}",
                                                        page_age=r[2] if len(r) > 2 else None)
                                   for i, r in enumerate(results or [])])
    blocks = [ServerToolUseBlock(type="server_tool_use", id="srvtoolu_1", name="web_search", input={"query": query})
              .model_dump(exclude_none=True),
              WebSearchToolResultBlock(type="web_search_tool_result", tool_use_id="srvtoolu_1", content=content)
              .model_dump(exclude_none=True)] if searched else []
    if answer:
        blocks.append({"type": "text", "text": answer})
    return {"content": blocks, "stop_reason": "end_turn", "usage": use or usage()}


PROPOSAL = {"verdict": "tp_resolved", "confidence": 82, "priority": "P2",
            "reasoning": "Sinkholed lookups of a malicious domain.\n\n- No connection reached it.\n- Scan the host.",
            "sources": [{"title": "VirusTotal", "url": "https://vt.example/evil"}],
            "followups": [{"kind": "domain", "value": "evil-cdn.test", "action": "Investigate", "why": "Known bad."}],
            "open_questions": ["Which page loads the domain?"]}


def proposal(use: dict | None = None, **changes) -> dict:
    return tool_use(("submit_proposal", {**PROPOSAL, **changes}), use=use)


@pytest.fixture
def model():
    return FakeModel()


@pytest.fixture
def client(tmp_path, http_factory, clock, sleeps, model):
    app = create_app(db_path=tmp_path / "test.duckdb", http_factory=http_factory, clock=clock, sleep=sleeps.append,
                     llm_factory=model)
    with TestClient(app) as c:
        yield c


def upload(client, content: bytes, filename="export.csv", tenant="tenant-a"):
    return client.post("/api/imports", data={"tenant": tenant}, files={"file": (filename, content)})


def wait_for_run(client, run_id, tries=500) -> dict:
    import time
    for _ in range(tries):
        run = client.get(f"/api/ai/runs/{run_id}").json()
        if run["status"] != "running":
            return run
        time.sleep(0.02)
    raise AssertionError("AI run did not finish")


def wait_for_enrichment(client, tries=200):
    import time
    for _ in range(tries):
        status = client.get("/api/enrich/status").json()
        if not status["running"]:
            return status
        time.sleep(0.02)
    raise AssertionError("enrichment job did not finish")
