import pytest
from fastapi.testclient import TestClient

from pti.app import create_app


@pytest.fixture
def client(tmp_path):
    app = create_app(db_path=tmp_path / "test.duckdb")
    with TestClient(app) as c:
        yield c


def upload(client, content: bytes, filename="export.csv", tenant="tenant-a"):
    return client.post("/api/imports", data={"tenant": tenant}, files={"file": (filename, content)})
