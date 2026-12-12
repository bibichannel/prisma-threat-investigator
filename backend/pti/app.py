"""HTTP API. Listens on localhost only; serves the built frontend when present."""
from __future__ import annotations

import shutil
import tempfile
import threading
from dataclasses import asdict
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Response, UploadFile
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

STATIC = Path(__file__).parent / "static"

from . import cases, db, ingest, packets, retention, search, stats, tenants, verdicts


class StatusChange(BaseModel):
    status: str | None = None
    note: str | None = None


class BulkStatusChange(StatusChange):
    ids: list[str]


def create_app(db_path: Path | str) -> FastAPI:
    app = FastAPI(title="Prisma Threat Investigator")
    con = db.connect(db_path)
    packets.index_payloads(con)  # databases from before payload search
    lock = threading.Lock()

    @app.post("/api/imports")
    def create_import(tenant: str = Form(...), file: UploadFile = File(...)):
        with tempfile.NamedTemporaryFile(delete=False, suffix=Path(file.filename or "").suffix) as tmp:
            shutil.copyfileobj(file.file, tmp)
            tmp_path = Path(tmp.name)
        try:
            with lock:
                c = con.cursor()
                tenant = tenants.canonical(c, tenant)
                result = ingest.import_file(c, tmp_path, file.filename or "upload", tenant)
                tenants.remember(c, tenant)
                retention.purge(c, tenant)
                packets.index_payloads(c)
                cases.rebuild(c, tenant)
        except (ingest.ImportRejected, tenants.InvalidTenant) as e:
            raise HTTPException(status_code=422, detail=str(e))
        finally:
            tmp_path.unlink(missing_ok=True)
        return asdict(result)

    @app.get("/api/imports")
    def list_imports():
        rows = con.cursor().execute(
            "SELECT id, tenant, filename, imported_at, rows, duplicates, expired, first_ts, last_ts FROM imports ORDER BY id DESC"
        ).fetchall()
        keys = ["id", "tenant", "filename", "imported_at", "rows", "duplicates", "expired", "first_ts", "last_ts"]
        return [dict(zip(keys, r)) for r in rows]

    @app.get("/api/cases")
    def list_cases(tenant: str | None = None, tier: str | None = None, status: str | None = None, limit: int = 1000):
        return cases.list_cases(con.cursor(), tenant=tenant, tier=tier, status=status, limit=limit)

    def change_status(ids: list[str], change: StatusChange) -> int:
        try:
            with lock:
                return verdicts.set_status(con.cursor(), ids, change.status, change.note)
        except verdicts.InvalidStatus as e:
            raise HTTPException(status_code=422, detail=str(e))

    @app.post("/api/cases/status")
    def bulk_status(change: BulkStatusChange):
        return {"updated": change_status(change.ids, change)}

    @app.post("/api/cases/{case_id}/status")
    def case_status(case_id: str, change: StatusChange):
        if not verdicts.exists(con.cursor(), case_id):
            raise HTTPException(status_code=404, detail="Case not found")
        change_status([case_id], change)
        with lock:
            return cases.get_case(con.cursor(), case_id)

    @app.get("/api/cases/{case_id}")
    def get_case(case_id: str):
        case = cases.get_case(con.cursor(), case_id)
        if case is None:
            raise HTTPException(status_code=404, detail="Case not found")
        return case

    @app.get("/api/cases/{case_id}/packets.pcap")
    def get_case_pcap(case_id: str):
        raw = cases.case_packets(con.cursor(), case_id)
        if not raw:
            raise HTTPException(status_code=404, detail="No packet captures for this case")
        return Response(packets.to_pcap(raw), media_type="application/vnd.tcpdump.pcap",
                        headers={"Content-Disposition": f'attachment; filename="{case_id}.pcap"'})

    @app.get("/api/queue")
    def get_queue(tenant: str | None = None, tier: str | None = None, q: str | None = None,
                  status: str | None = None, category: str | None = None, action: str | None = None,
                  date_from: str | None = None, date_to: str | None = None):
        return cases.queue(con.cursor(), tenant=tenant, tier=tier, q=q, status=status, category=category, action=action,
                           date_from=date_from, date_to=date_to)

    @app.get("/api/search")
    def run_search(q: str, tenant: str | None = None, date_from: str | None = None, date_to: str | None = None,
                   tier: str | None = None, action: str | None = None, category: str | None = None):
        try:
            return search.search(con.cursor(), q, tenant=tenant, date_from=date_from, date_to=date_to, tier=tier,
                                 action=action, category=category)
        except search.InvalidQuery as e:
            raise HTTPException(status_code=422, detail=str(e))

    @app.get("/api/overview")
    def get_overview(tenant: str):
        return stats.overview(con.cursor(), tenant)

    @app.get("/api/tenants/saved")
    def get_saved_tenants():
        return tenants.saved(con.cursor())

    @app.get("/api/tenants")
    def get_tenants():
        return stats.tenants(con.cursor())

    if STATIC.is_dir():
        app.mount("/", StaticFiles(directory=STATIC, html=True), name="ui")

    return app
