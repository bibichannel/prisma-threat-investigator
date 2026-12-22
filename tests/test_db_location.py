"""Where `pti` keeps its database: in the project folder, taking along one from the old default (~/.pti)."""
import subprocess
import sys

import duckdb
import pytest
from fakelog import malware_dns, to_csv
from fastapi.testclient import TestClient

from conftest import upload
from pti import __main__ as cli
from pti import location


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(location.Path, "home", lambda: home)
    return home


@pytest.fixture
def project(tmp_path, monkeypatch, home):
    project = tmp_path / "project"
    project.mkdir()
    (project / "pyproject.toml").touch()
    monkeypatch.setattr(location, "PROJECT", project)
    return project


@pytest.fixture
def start(monkeypatch):
    """Run the `pti` command with a client in place of the web server; returns what `use(client)` returns."""
    def run(*args, use=lambda c: None):
        got = []

        def serve(app, **kw):
            with TestClient(app) as c:
                got.append(use(c))
        monkeypatch.setattr(cli.uvicorn, "run", serve)
        monkeypatch.setattr(sys, "argv", ["pti", "--no-browser", *map(str, args)])
        cli.main()
        return got[0]
    return run


def tenants(client):
    return client.get("/api/tenants").json()


def fill(client):
    assert upload(client, to_csv(malware_dns())).status_code == 200
    return tenants(client)


def test_new_database_is_created_in_the_project_folder(start, project, home):
    start()
    assert (project / "data" / "pti.duckdb").exists()
    assert not (home / ".pti").exists()


def test_database_at_the_old_default_is_moved_with_its_data(start, project, home, capsys):
    old = home / ".pti" / "pti.duckdb"
    before = start("--db", old, use=fill)
    assert before
    assert start(use=tenants) == before
    assert not old.exists()
    assert "Moved" in capsys.readouterr().out


def test_changes_left_in_the_wal_file_are_moved_too(project, home):
    old = home / ".pti" / "pti.duckdb"
    old.parent.mkdir()
    # a process that dies without closing the database leaves its last changes in the .wal file
    subprocess.run([sys.executable, "-c", "import duckdb, os, sys; c = duckdb.connect(sys.argv[1]);"
                    "c.execute('CREATE TABLE t AS SELECT 7 AS n'); os._exit(0)", str(old)], check=True)
    assert old.with_name("pti.duckdb.wal").exists()
    with duckdb.connect(str(location.default_db())) as con:
        assert con.execute("SELECT n FROM t").fetchall() == [(7,)]


def test_project_database_wins_and_the_old_one_is_left_alone(start, project, home, capsys):
    old = home / ".pti" / "pti.duckdb"
    start()
    start("--db", old, use=fill)
    content = old.read_bytes()
    assert not start(use=tenants)
    assert old.read_bytes() == content
    assert str(old) in capsys.readouterr().out


def test_old_database_open_elsewhere_stops_the_start(start, project, home):
    old = home / ".pti" / "pti.duckdb"
    old.parent.mkdir()
    other = subprocess.Popen([sys.executable, "-c", "import duckdb, sys; c = duckdb.connect(sys.argv[1]);"
                              "print('open', flush=True); sys.stdin.read()", str(old)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        other.stdout.readline()
        with pytest.raises(SystemExit) as stop:
            start()
        assert str(old) in str(stop.value)
        assert old.exists() and not (project / "data" / "pti.duckdb").exists()
    finally:
        other.communicate()


def test_db_option_never_touches_the_old_database(start, project, home, tmp_path):
    old = home / ".pti" / "pti.duckdb"
    start("--db", old)
    start("--db", tmp_path / "other.duckdb")
    assert old.exists() and not (project / "data").exists()


def test_installed_without_a_checkout_keeps_the_old_default(project, home):
    (project / "pyproject.toml").unlink()
    assert location.default_db() == home / ".pti" / "pti.duckdb"
