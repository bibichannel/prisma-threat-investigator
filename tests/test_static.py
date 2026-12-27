"""The built UI is served so that a new build shows up on the next page load."""
import pytest
from fastapi.testclient import TestClient

import pti.app


@pytest.fixture
def static(tmp_path, monkeypatch):
    folder = tmp_path / "static"
    (folder / "assets").mkdir(parents=True)
    (folder / "index.html").write_text("<p>old build</p>")
    (folder / "assets" / "index-abc123.js").write_text("// old build")
    monkeypatch.setattr(pti.app, "STATIC", folder)
    return folder


@pytest.fixture
def ui(static, tmp_path):
    with TestClient(pti.app.create_app(db_path=tmp_path / "ui.duckdb")) as c:
        yield c


@pytest.mark.parametrize("path", ["/", "/index.html"])
def test_page_is_checked_on_every_load(ui, path):
    first = ui.get(path)
    assert first.headers["cache-control"] == "no-cache"
    again = ui.get(path, headers={"if-none-match": first.headers["etag"]})
    assert again.status_code == 304
    assert again.headers["cache-control"] == "no-cache"


def test_new_build_replaces_the_page_without_a_restart(ui, static):
    etag = ui.get("/").headers["etag"]
    (static / "index.html").write_text("<p>a newer build</p>")
    page = ui.get("/", headers={"if-none-match": etag})
    assert page.status_code == 200
    assert "a newer build" in page.text


def test_hashed_assets_may_be_cached(ui):
    asset = ui.get("/assets/index-abc123.js")
    assert asset.status_code == 200
    assert "cache-control" not in asset.headers
