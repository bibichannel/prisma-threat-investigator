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


@pytest.fixture
def client(tmp_path, http_factory, clock, sleeps):
    app = create_app(db_path=tmp_path / "test.duckdb", http_factory=http_factory, clock=clock, sleep=sleeps.append)
    with TestClient(app) as c:
        yield c


def upload(client, content: bytes, filename="export.csv", tenant="tenant-a"):
    return client.post("/api/imports", data={"tenant": tenant}, files={"file": (filename, content)})


def wait_for_enrichment(client, tries=200):
    import time
    for _ in range(tries):
        status = client.get("/api/enrich/status").json()
        if not status["running"]:
            return status
        time.sleep(0.02)
    raise AssertionError("enrichment job did not finish")
