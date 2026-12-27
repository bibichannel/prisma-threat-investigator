"""HTTP API. Listens on localhost only; serves the built frontend when present."""
from __future__ import annotations

import csv
import io
import shutil
import ssl
import tempfile
import threading
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from fastapi import FastAPI, File, Form, HTTPException, Query, Response, UploadFile
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
import httpx
from pydantic import BaseModel

STATIC = Path(__file__).parent / "static"

from .columns import SLS_COLUMNS, db_name
from .period import InvalidPeriod, Period
from . import anonymize as anonymizer
from . import ai, ai_batch, ai_export, allowlist, cases, db, docs, enrich, followup, gaps, ingest, insights, packets, report_excel, report_word, reports, retention, search, stats, tenants, topology, verdicts
from . import months as months_view


class UiFiles(StaticFiles):
    """The built UI. The browser checks the page on every load, so a new build shows up at once; the files in assets/
    have a content hash in their name and need no check."""

    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        if Path(path).parts[:1] != ("assets",):
            response.headers["Cache-Control"] = "no-cache"
        return response


class StatusChange(BaseModel):
    status: str | None = None
    note: str | None = None


class FollowupChange(BaseModel):
    type: str
    target: str
    action: str | None = None  # None goes back to the tool's suggestion


class BulkStatusChange(StatusChange):
    ids: list[str]


class AllowlistEntry(BaseModel):
    tenant: str
    conditions: dict[str, str]
    note: str | None = None


class EnrichmentSettings(BaseModel):
    keys: dict[str, str] | None = None
    internal_suffixes: list[str] | None = None
    customer_networks: list[str] | None = None
    auto_enrich: bool | None = None
    tls: dict[str, str | None] | None = None


class RetentionSettings(BaseModel):
    periods: dict[str, int]  # tenant -> months, 0 keeps everything
    confirm_delete: bool = False  # a shorter period deletes logs


class PseudonymSecret(BaseModel):
    secret: str


class AiSettings(BaseModel):
    base_url: str | None = None
    token: str | None = None  # None keeps the stored token, "" clears it
    auth_header: str | None = None
    models: list[dict] | None = None
    monthly_budget_usd: float | None = None
    token_cap_per_run: int | None = None
    web_search: str | None = None  # gateway, ddgs, searxng or none
    searxng_url: str | None = None
    custom_headers: str | None = None  # "Name: Value" per line; None keeps the stored ones, "" clears them
    search_model: str | None = None  # the model that runs gateway web searches; "" back to the default


class AiSearchTest(BaseModel):
    query: str


class AiRunRequest(BaseModel):
    model: str


class AiBatchRequest(BaseModel):
    case_ids: list[str]
    model: str
    include_similar: bool = False  # also investigate cases near-identical to another one of the selection


class AiAcceptTogether(BaseModel):
    runs: list[int]


class AiDecision(BaseModel):
    decision: str  # accept, edit or reject
    reason: str | None = None  # required to reject
    edits: dict | None = None  # edit: verdict, note and/or followups [{kind, value, action}]
    confirm: bool = False  # apply although the case changed since the run started


class EnrichRun(BaseModel):
    tenant: str


class NewReport(BaseModel):
    tenant: str
    month: str
    location: str | None = None


class ReportChanges(BaseModel):
    title: str | None = None
    narrative: str | None = None
    gap_ids: list[str] | None = None
    edits: dict[str, dict] | None = None  # what the analyst changed on the findings, see findings.py


def create_app(db_path: Path | str, http_factory: Callable[[ssl.SSLContext | bool], httpx.Client] | None = None,
               clock: Callable[[], datetime] | None = None,
               sleep: Callable[[float], None] | None = None, llm_factory: Callable | None = None) -> FastAPI:
    """`http_factory`, `clock`, `sleep` and `llm_factory` (builds the AI gateway client, see ai.default_llm) are
    replaced in tests so that no lookup or model call reaches the internet."""
    con = db.connect(db_path)
    packets.index_payloads(con)  # databases from before payload search
    cases.normalize_entities(con)  # databases from before user names were normalised
    lock = threading.Lock()
    enricher = enrich.Enricher(con, http_factory=http_factory, clock=clock, **({"sleep": sleep} if sleep else {}))
    ai_runner = ai.Runner(con, llm_factory=llm_factory, clock=clock, enricher=enricher)
    ai_batches = ai_batch.Batches(con, ai_runner)

    likes_cache: dict[str, tuple[tuple, dict]] = {}

    def tenant_lookalikes(tenant: str) -> dict[str, dict]:
        """cases.lookalikes, kept until an import, purge, status change or case rebuild touches the tenant: it reads
        every log of the tenant, too slow to repeat on each queue load."""
        c = con.cursor()
        key = c.execute("""SELECT (SELECT max(id) FROM imports), (SELECT count(*) FROM logs WHERE tenant = ?),
                                  (SELECT max(id) FROM case_events), (SELECT count(*) FROM cases WHERE tenant = ?)""",
                        [tenant, tenant]).fetchone()
        hit = likes_cache.get(tenant)
        if hit and hit[0] == key:
            return hit[1]
        likes = cases.lookalikes(c, tenant)
        likes_cache[tenant] = (key, likes)
        return likes

    def now() -> datetime:
        """Naive UTC, as stored in DuckDB TIMESTAMP columns."""
        t = clock() if clock else datetime.now(timezone.utc)
        return t.astimezone(timezone.utc).replace(tzinfo=None) if t.tzinfo else t

    def rebuild_cases(c, tenant: str) -> None:
        """Work the tenant's cases out again after its logs changed."""
        cases.rebuild(c, tenant, now())
        allowlist.apply_all(c, tenant, now())
        cases.flag_threat_lookalikes(c, tenant, tenant_lookalikes(tenant))

    @asynccontextmanager
    async def lifespan(_app):
        yield
        ai_batches.shutdown()  # first, so that no waiting run starts while the others end
        enricher.shutdown()
        ai_runner.shutdown()

    app = FastAPI(title="Prisma Threat Investigator", lifespan=lifespan)

    @app.exception_handler(InvalidPeriod)
    async def invalid_period(_request, exc: InvalidPeriod):
        return JSONResponse(status_code=422, content={"detail": str(exc)})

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
                rebuild_cases(c, tenant)
                if enrich.auto_enrich(c):
                    enricher.schedule(tenant)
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
    def list_cases(tenant: str | None = None, tier: str | None = None, status: str | None = None,
                   date_from: str | None = None, date_to: str | None = None, location: str | None = None,
                   limit: int = 1000):
        if location and not tenant:
            raise HTTPException(status_code=422, detail="location needs a tenant")
        c = con.cursor()
        found = cases.list_cases(c, tenant=tenant, tier=tier, status=status, date_from=date_from, date_to=date_to,
                                 limit=limit if not location else 1_000_000)
        if location and tenant:
            here = cases.case_ids_in(c, Period(tenant, date_from, date_to, location))
            found = [x for x in found if x["id"] in here][:limit]
        return found

    def set_status_locked(c, ids: list[str], status: str | None, note: str | None, ai_run: int | None = None) -> int:
        """verdicts.set_status and what follows a verdict; the caller holds `lock`."""
        before = dict(c.execute(f"SELECT id, status FROM cases WHERE id IN ({', '.join('?' * len(ids))})",
                                ids).fetchall()) if ids else {}
        updated = verdicts.set_status(c, ids, status, note, now(), ai_run=ai_run)
        # a true positive verdict given or withdrawn, or a case reopened: re-flag look-alikes of threats
        reopened = status in verdicts.OPEN and any(s not in verdicts.OPEN for s in before.values())
        if status and (status == "tp_resolved" or "tp_resolved" in before.values() or reopened):
            for (tenant,) in c.execute(f"SELECT DISTINCT tenant FROM cases WHERE id IN "
                                       f"({', '.join('?' * len(before))})", list(before)).fetchall():
                cases.flag_threat_lookalikes(c, tenant, tenant_lookalikes(tenant))
        return updated

    def change_status(ids: list[str], change: StatusChange) -> int:
        try:
            with lock:
                return set_status_locked(con.cursor(), ids, change.status, change.note)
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
        c = con.cursor()
        case = cases.get_case(c, case_id)
        if case is None:
            raise HTTPException(status_code=404, detail="Case not found")
        enricher.attach(c, case["iocs"])
        return case

    @app.put("/api/cases/{case_id}/followup")
    def case_followup(case_id: str, change: FollowupChange):
        """Set (or reset) the follow-up action of one indicator of a case; returns the case."""
        with lock:
            c = con.cursor()
            if not verdicts.exists(c, case_id):
                raise HTTPException(status_code=404, detail="Case not found")
            try:
                followup.set_override(c, case_id, change.type, change.target, change.action, verdicts.analyst(), now())
            except followup.InvalidAction as e:
                raise HTTPException(status_code=422, detail=str(e))
            case = cases.get_case(c, case_id)
            enricher.attach(c, case["iocs"])
            return case

    @app.get("/api/cases/{case_id}/topology")
    def get_case_topology(case_id: str):
        c = con.cursor()
        case = cases.get_case(c, case_id)
        if not case:
            raise HTTPException(status_code=404, detail="Case not found")
        return topology.build(c, case)

    @app.post("/api/cases/{case_id}/enrich")
    def enrich_case(case_id: str, force: bool = False):
        """Look up this case's IOCs now (blocking); cached answers younger than 7 days are reused."""
        c = con.cursor()
        case = cases.get_case(c, case_id)
        if case is None:
            raise HTTPException(status_code=404, detail="Case not found")
        enricher.enrich(c, case["iocs"][:cases.ENRICH_LIMIT], force=force)  # the busiest; the rest on later runs
        enricher.attach(c, case["iocs"])
        return case

    @app.get("/api/settings/enrichment")
    def get_enrichment_settings():
        return enrichment_settings(con.cursor())

    @app.put("/api/settings/enrichment")
    def put_enrichment_settings(body: EnrichmentSettings):
        c = con.cursor()
        try:
            enrich.update_settings(c, keys=body.keys, suffixes=body.internal_suffixes, auto=body.auto_enrich,
                                   networks=body.customer_networks, tls=body.tls)
        except enrich.InvalidSetting as e:
            raise HTTPException(status_code=422, detail=str(e))
        if body.tls is not None:
            enricher.reload_tls(c)
        return enrichment_settings(c)

    @app.get("/api/settings/retention")
    def get_retention():
        return retention.settings(con.cursor())

    @app.put("/api/settings/retention")
    def put_retention(body: RetentionSettings):
        with lock:
            c = con.cursor()
            try:
                shortened = retention.change(c, body.periods, body.confirm_delete)
            except retention.InvalidPeriods as e:
                raise HTTPException(status_code=422, detail=str(e))
            except retention.DeletesLogs as e:
                raise HTTPException(status_code=409, detail=str(e))
            for tenant in shortened:
                rebuild_cases(c, tenant)
            return retention.settings(c)

    @app.get("/api/settings/pseudonymization")
    def get_pseudonym_secret():
        """The only response that carries the secret: exports and other settings never do."""
        return {"secret": anonymizer.current_secret(con.cursor())}

    @app.put("/api/settings/pseudonymization")
    def put_pseudonym_secret(body: PseudonymSecret):
        c = con.cursor()
        try:
            anonymizer.set_secret(c, body.secret)
        except anonymizer.InvalidSecret as e:
            raise HTTPException(status_code=422, detail=str(e))
        return {"secret": anonymizer.current_secret(c)}

    @app.post("/api/settings/pseudonymization/generate")
    def generate_pseudonym_secret():
        return {"secret": anonymizer.new_secret(con.cursor())}

    @app.get("/api/settings/ai")
    def get_ai_settings():
        return ai.settings(con.cursor())

    @app.put("/api/settings/ai")
    def put_ai_settings(body: AiSettings):
        c = con.cursor()
        try:
            ai.update_settings(c, base_url=body.base_url, token=body.token, auth_header=body.auth_header,
                               models_=body.models, monthly_budget_usd=body.monthly_budget_usd,
                               token_cap_per_run=body.token_cap_per_run, web_search_=body.web_search,
                               searxng_url=body.searxng_url, custom_headers_=body.custom_headers,
                               search_model_=body.search_model)
        except ai.InvalidSetting as e:
            raise HTTPException(status_code=422, detail=str(e))
        return ai.settings(c)

    @app.post("/api/settings/ai/test")
    def test_ai_connection():
        try:
            return ai.test_connection(con.cursor(), ai_runner.llm_factory)
        except ai.CannotRun as e:
            raise HTTPException(status_code=422, detail=str(e))

    @app.post("/api/settings/ai/test-search")
    def test_ai_search(body: AiSearchTest):
        """One web search through the gateway on the search model, with the saved settings."""
        try:
            return ai.test_search(con.cursor(), body.query, llm_factory=ai_runner.llm_factory)
        except ai.CannotRun as e:
            raise HTTPException(status_code=422, detail=str(e))

    @app.get("/api/ai/usage")
    def ai_usage(month: str | None = None):
        """Runs, tokens and cost by model for a calendar month (YYYY-MM, local time; default: this month)."""
        try:
            return ai.month_usage(con.cursor(), ai_runner.clock(), month)
        except ai.InvalidSetting as e:
            raise HTTPException(status_code=422, detail=str(e))

    @app.post("/api/cases/{case_id}/ai/runs", status_code=202)
    def start_ai_run(case_id: str, body: AiRunRequest):
        """Start an AI investigation of the case in the background; poll GET /api/ai/runs/{id}."""
        try:
            return ai_runner.start(case_id, body.model)
        except LookupError as e:
            raise HTTPException(status_code=404, detail=str(e))
        except ai.CannotRun as e:
            raise HTTPException(status_code=422, detail=str(e))

    @app.get("/api/cases/{case_id}/ai/runs")
    def list_ai_runs(case_id: str):
        return ai.list_runs(con.cursor(), case_id)

    @app.get("/api/ai/runs/export")
    def export_ai_runs(month: str | None = None, model: str | None = None):
        """Pseudonymized JSON Lines file of the AI runs and decisions: a summary line, then one line per run.
        month: YYYY-MM in local time (default: every month); model: one model's runs."""
        try:
            body = "".join(ai_export.export_lines(con.cursor(), ai_runner.clock(), month or None, model or None))
        except ai.InvalidSetting as e:
            raise HTTPException(status_code=422, detail=str(e))
        name = ai_export.filename(month or None, model or None)
        return Response(body, media_type="application/x-ndjson; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/api/ai/runs/{run_id}")
    def get_ai_run(run_id: int):
        run = ai.get_run(con.cursor(), run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="Run not found")
        return run

    def decide_locked(c, run_id: int, body: AiDecision) -> dict:
        """Check a decision, apply it to the case and record it; the caller holds `lock`."""
        plan = ai.plan_decision(c, run_id, body.decision, reason=body.reason, edits=body.edits, confirm=body.confirm)
        by, case_id = verdicts.analyst(), plan["run"]["case_id"]
        if plan["kind"] != "rejected":
            set_status_locked(c, [case_id], plan["status"], plan["note"], ai_run=run_id)
            for f in plan["followups"]:
                followup.set_override(c, case_id, f["kind"], f["value"], f["action"], ai.ai_assisted(by, run_id), now())
        return ai.record_decision(c, plan, by, now())

    @app.post("/api/ai/runs/{run_id}/decision")
    def decide_ai_run(run_id: int, body: AiDecision):
        """Accept, edit or reject the run's proposal. Accept and edit set the status, note and follow-up actions
        through the same paths as a manual change, marked AI-assisted with the run id; returns the run."""
        with lock:
            try:
                return decide_locked(con.cursor(), run_id, body)
            except LookupError as e:
                raise HTTPException(status_code=404, detail=str(e))
            except ai.CannotDecide as e:
                raise HTTPException(status_code=409, detail=str(e))
            except (ai.InvalidDecision, verdicts.InvalidStatus) as e:
                raise HTTPException(status_code=422, detail=str(e))

    @app.get("/api/ai/proposals")
    def list_ai_proposals(tenant: str):
        """The proposals on the tenant's open cases that wait for a decision."""
        return ai_batch.proposals(con.cursor(), tenant)

    @app.post("/api/ai/proposals/accept")
    def accept_ai_proposals(body: AiAcceptTogether):
        """Accept several proposals as they are: benign and false positive ones, on cases that did not change since.
        The others are left alone and returned with the reason."""
        accepted, skipped = [], []
        with lock:
            c = con.cursor()
            for run_id in dict.fromkeys(body.runs):
                run = ai.get_run(c, run_id)
                why = "Run not found" if run is None else ai_batch.together(c, run)
                if why is None:
                    try:
                        decide_locked(c, run_id, AiDecision(decision="accept"))
                    except (LookupError, ai.CannotDecide, ai.InvalidDecision, verdicts.InvalidStatus) as e:
                        why = str(e)
                if why is None:
                    accepted.append(run_id)
                else:
                    skipped.append({"run": run_id, "case_id": run and run["case_id"], "reason": why})
        return {"accepted": accepted, "skipped": skipped}

    @app.post("/api/ai/batches/preview")
    def preview_ai_batch(body: AiBatchRequest):
        """What a selection of cases would come to: nothing is started."""
        return ai_batch.plan(con.cursor(), body.case_ids, body.model, body.include_similar, ai_runner.clock())

    @app.post("/api/ai/batches", status_code=202)
    def start_ai_batch(body: AiBatchRequest):
        """Investigate several cases in the background, a few at a time; poll GET /api/ai/batches/latest."""
        try:
            return ai_batches.start(body.case_ids, body.model, body.include_similar)
        except (ai.CannotRun, ai_batch.NothingToRun) as e:
            raise HTTPException(status_code=422, detail=str(e))

    @app.get("/api/ai/batches/latest")
    def latest_ai_batch(tenant: str):
        """The tenant's latest batch, null when there was none."""
        return ai_batch.progress(con.cursor(), tenant)

    @app.post("/api/ai/batches/{batch_id}/cancel")
    def cancel_ai_batch(batch_id: int):
        """Take the cases that still wait out of the line; the runs that are going finish."""
        c = con.cursor()
        row = c.execute("SELECT c.tenant FROM ai_runs r JOIN cases c ON c.id = r.case_id WHERE r.batch_id = ? LIMIT 1",
                        [batch_id]).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Batch not found")
        ai_batches.cancel_waiting(batch=batch_id)
        return ai_batch.progress(c, row[0])

    @app.post("/api/ai/runs/{run_id}/cancel")
    def cancel_ai_run(run_id: int):
        run = ai.get_run(con.cursor(), run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="Run not found")
        if not ai_batches.cancel_waiting(run_id=run_id) and not ai_runner.cancel(run_id):
            raise HTTPException(status_code=409, detail=f"Run {run_id} is not running")
        return ai.get_run(con.cursor(), run_id)

    def enrichment_settings(c) -> dict:
        s = enrich.settings(c)
        s["tls"]["error"] = enricher.tls_error
        return s

    @app.post("/api/enrich/run", status_code=202)
    def run_enrichment(body: EnrichRun):
        enricher.schedule(body.tenant)
        return enricher.status

    @app.get("/api/enrich/status")
    def enrichment_status():
        return enricher.status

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
                  date_from: str | None = None, date_to: str | None = None, group_by: str = "entity",
                  lookalike: str | None = None, ai_proposal: bool = False):
        if group_by not in cases.GROUP_BY:
            raise HTTPException(status_code=422, detail=f"group_by must be one of {', '.join(cases.GROUP_BY)}")
        if lookalike and lookalike not in set(cases.LOOKALIKE_KINDS.values()):
            raise HTTPException(status_code=422, detail="lookalike must be not_a_threat or threat")
        return cases.queue(con.cursor(), tenant=tenant, tier=tier, q=q, status=status, category=category, action=action,
                           date_from=date_from, date_to=date_to, group_by=group_by, lookalike=lookalike,
                           likes=tenant_lookalikes(tenant) if tenant else {},
                           only=ai_batch.undecided(con.cursor()) if ai_proposal else None)

    @app.get("/api/lookalikes")
    def get_lookalikes(tenant: str):
        """Open cases that look like a case closed as false positive or benign."""
        return [{"case_id": k, "like": v} for k, v in sorted(tenant_lookalikes(tenant).items())]

    @app.get("/api/allowlist")
    def list_allowlist(tenant: str):
        return allowlist.entries(con.cursor(), tenant)

    @app.post("/api/allowlist/preview")
    def preview_allowlist(entry: AllowlistEntry):
        try:
            return allowlist.preview(con.cursor(), entry.tenant, entry.conditions)
        except allowlist.InvalidEntry as e:
            raise HTTPException(status_code=422, detail=str(e))

    @app.post("/api/allowlist", status_code=201)
    def add_allowlist(entry: AllowlistEntry):
        try:
            with lock:
                return allowlist.add(con.cursor(), entry.tenant, entry.conditions, entry.note,
                                     verdicts.analyst(), now())
        except allowlist.InvalidEntry as e:
            raise HTTPException(status_code=422, detail=str(e))

    @app.delete("/api/allowlist/{entry_id}", status_code=204)
    def delete_allowlist(entry_id: int):
        with lock:
            if not allowlist.remove(con.cursor(), entry_id):
                raise HTTPException(status_code=404, detail="Allowlist entry not found")
        return Response(status_code=204)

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

    @app.get("/api/gaps")
    def get_gaps(tenant: str, date_from: str | None = None, date_to: str | None = None, location: str | None = None):
        return gaps.detect(con.cursor(), tenant, date_from, date_to, location)

    @app.get("/api/gaps/reduction")
    def get_gaps_reduction(tenant: str, date_from: str | None = None, date_to: str | None = None,
                           location: str | None = None, ids: list[str] | None = Query(None)):
        return gaps.total_reduction(con.cursor(), tenant, date_from, date_to, location, ids)

    @app.get("/api/stats")
    def get_stats(tenant: str, date_from: str | None = None, date_to: str | None = None, location: str | None = None):
        return stats.period_stats(con.cursor(), tenant, date_from, date_to, location)

    @app.get("/api/locations")
    def get_locations(tenant: str, date_from: str | None = None, date_to: str | None = None):
        return insights.locations(con.cursor(), tenant, date_from, date_to)

    @app.get("/api/geo")
    def get_geo(tenant: str, date_from: str | None = None, date_to: str | None = None, location: str | None = None):
        return insights.geo(con.cursor(), tenant, date_from, date_to, location)

    @app.get("/api/trend")
    def get_trend(tenant: str, location: str | None = None):
        return insights.trend(con.cursor(), tenant, location)

    @app.get("/api/months")
    def get_months(tenant: str, month: str, months: int = 6, location: str | None = None):
        return months_view.compare(con.cursor(), tenant, month, months, location)

    @app.get("/api/rising")
    def get_rising(tenant: str, month: str, location: str | None = None):
        return insights.rising(con.cursor(), tenant, month, location)

    @app.get("/api/triage")
    def get_triage(tenant: str):
        return insights.triage(con.cursor(), tenant, now())

    @app.post("/api/reports", status_code=201)
    def create_report(body: NewReport):
        try:
            return reports.create(con.cursor(), body.tenant, body.month, body.location)
        except reports.InvalidReport as e:
            raise HTTPException(status_code=422, detail=str(e))

    @app.get("/api/reports")
    def list_reports(tenant: str | None = None):
        return reports.list_reports(con.cursor(), tenant)

    def _report(c, rid: int) -> dict:
        r = reports.get(c, rid)
        if r is None:
            raise HTTPException(status_code=404, detail="Report not found")
        return r

    @app.get("/api/reports/{rid}")
    def get_report(rid: int):
        return _report(con.cursor(), rid)

    @app.put("/api/reports/{rid}")
    def update_report(rid: int, body: ReportChanges):
        c = con.cursor()
        _report(c, rid)
        try:
            return reports.update(c, rid, body.model_dump(exclude_none=True))
        except reports.InvalidReport as e:
            raise HTTPException(422, str(e)) from e

    @app.get("/api/reports/{rid}/findings")
    def report_findings(rid: int):
        c = con.cursor()
        return reports.review(c, _report(c, rid))

    def _report_file(rid: int, kind: str, anon: bool) -> Response:
        c = con.cursor()
        r = _report(c, rid)
        body = reports.content(c, r, logs=kind == "xlsx")
        if anon:
            body = anonymizer.report_content(c, body)
        data, media = ((report_word.render(body), "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
                       if kind == "docx" else
                       (report_excel.render(body), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"))
        name = reports.filename(r, kind, anonymised=anon)
        return Response(data, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/api/reports/{rid}/docx")
    def report_docx(rid: int, anonymize: bool = False):
        return _report_file(rid, "docx", anonymize)

    @app.get("/api/reports/{rid}/xlsx")
    def report_xlsx(rid: int, anonymize: bool = False):
        return _report_file(rid, "xlsx", anonymize)

    @app.get("/api/export/logs.csv")
    def export_logs(tenant: str, date_from: str | None = None, date_to: str | None = None, anonymize: bool = True):
        """Raw logs of a period in the SLS column layout; anonymised unless asked otherwise."""
        c = con.cursor()
        period = Period(tenant, date_from, date_to)
        cols = [db_name(col) for col in SLS_COLUMNS]
        p = anonymizer.Pseudonymizer(c, tenant) if anonymize else None
        sql = f"SELECT {', '.join(cols)} FROM logs {period.where} ORDER BY ts"

        def lines():  # streamed in chunks: a month can hold hundreds of thousands of rows
            cur = con.cursor()  # runs in the response thread
            cur.execute(sql, period.params)
            out = io.StringIO()
            w = csv.DictWriter(out, fieldnames=SLS_COLUMNS)
            w.writeheader()
            while batch := cur.fetchmany(5000):
                for row in batch:
                    d = dict(zip(SLS_COLUMNS, row))
                    w.writerow(anonymizer.log_row(p, d) if p else d)
                yield out.getvalue()
                out.seek(0); out.truncate()
            yield out.getvalue()
            cur.close()

        suffix = "-anonymised" if anonymize else ""
        name = f"threat-logs-{'customer' if anonymize else tenant}-{date_from or 'all'}{suffix}.csv"
        return StreamingResponse(lines(), media_type="text/csv; charset=utf-8",
                                 headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/api/docs")
    def list_docs():
        return docs.pages()

    @app.get("/api/docs/{slug}")
    def get_doc(slug: str):
        found = docs.page(slug)
        if found is None:
            raise HTTPException(status_code=404, detail="No such page")
        return found

    @app.get("/api/tenants/saved")
    def get_saved_tenants():
        return tenants.saved(con.cursor())

    @app.get("/api/tenants")
    def get_tenants():
        return stats.tenants(con.cursor())

    if STATIC.is_dir():
        app.mount("/", UiFiles(directory=STATIC, html=True), name="ui")

    return app
