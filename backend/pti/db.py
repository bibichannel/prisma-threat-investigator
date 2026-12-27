"""DuckDB storage. One local file holds everything; nothing leaves the machine."""
from pathlib import Path

import duckdb

from .columns import DB_COLUMNS

SCHEMA = f"""
CREATE SEQUENCE IF NOT EXISTS import_seq;
CREATE SEQUENCE IF NOT EXISTS case_seq;
CREATE TABLE IF NOT EXISTS imports (
    id INTEGER PRIMARY KEY DEFAULT nextval('import_seq'),
    tenant VARCHAR NOT NULL,
    filename VARCHAR,
    imported_at TIMESTAMP DEFAULT current_timestamp,
    rows INTEGER, duplicates INTEGER,
    first_ts TIMESTAMP, last_ts TIMESTAMP
);
CREATE TABLE IF NOT EXISTS tenants (
    name VARCHAR PRIMARY KEY,
    created_at TIMESTAMP DEFAULT current_timestamp
);
CREATE TABLE IF NOT EXISTS logs (
    tenant VARCHAR NOT NULL,
    import_id INTEGER,
    ts TIMESTAMP,
    dedup_key VARCHAR,
    {", ".join(f"{c} VARCHAR" for c in DB_COLUMNS)}
);
CREATE TABLE IF NOT EXISTS cases (
    id VARCHAR PRIMARY KEY,
    case_key VARCHAR UNIQUE NOT NULL,
    tenant VARCHAR, entity VARCHAR, category VARCHAR, threat VARCHAR,
    inbound BOOLEAN, tier VARCHAR, score INTEGER, reason VARCHAR,
    log_count INTEGER, days INTEGER, top_severity VARCHAR, actions VARCHAR,
    first_ts TIMESTAMP, last_ts TIMESTAMP, mitre VARCHAR, mitre_name VARCHAR
);
ALTER TABLE logs ADD COLUMN IF NOT EXISTS payload_text VARCHAR;
ALTER TABLE cases ADD COLUMN IF NOT EXISTS base_tier VARCHAR;
ALTER TABLE cases ADD COLUMN IF NOT EXISTS base_score INTEGER;
ALTER TABLE cases ADD COLUMN IF NOT EXISTS base_reason VARCHAR;
ALTER TABLE cases ADD COLUMN IF NOT EXISTS status VARCHAR DEFAULT 'new';
ALTER TABLE cases ADD COLUMN IF NOT EXISTS verdict_log_count INTEGER;
UPDATE cases SET base_tier = tier, base_score = score, base_reason = reason WHERE base_tier IS NULL;
UPDATE cases SET status = 'new' WHERE status IS NULL;
-- when the case first showed up in this tool, and in which import (time to resolve, "new since last import")
ALTER TABLE cases ADD COLUMN IF NOT EXISTS opened_at TIMESTAMP;
ALTER TABLE cases ADD COLUMN IF NOT EXISTS opened_import INTEGER;
CREATE SEQUENCE IF NOT EXISTS event_seq;
CREATE TABLE IF NOT EXISTS case_events (
    id INTEGER PRIMARY KEY DEFAULT nextval('event_seq'),
    case_id VARCHAR NOT NULL,
    created_at TIMESTAMP DEFAULT current_timestamp,
    status VARCHAR,
    note VARCHAR
);
ALTER TABLE case_events ADD COLUMN IF NOT EXISTS changed_by VARCHAR;
CREATE TABLE IF NOT EXISTS purged (
    tenant VARCHAR, entity VARCHAR, category VARCHAR, threat VARCHAR,
    logs INTEGER, first_ts TIMESTAMP,
    PRIMARY KEY (tenant, entity, category, threat)
);
-- how long the raw logs of a tenant are kept (months NULL: the default, 0: for good) and up to when they were deleted
CREATE TABLE IF NOT EXISTS log_retention (tenant VARCHAR PRIMARY KEY, months INTEGER, deleted_before TIMESTAMP);
-- before this table existed, every deletion was at 92 days before the newest log
INSERT INTO log_retention (tenant, deleted_before)
    SELECT tenant, max(ts) - INTERVAL 92 DAY FROM logs WHERE tenant IN (SELECT tenant FROM purged) GROUP BY tenant
    ON CONFLICT DO NOTHING;
ALTER TABLE imports ADD COLUMN IF NOT EXISTS expired INTEGER;
UPDATE cases SET opened_at = (SELECT min(imported_at) FROM imports i WHERE i.tenant = cases.tenant)
 WHERE opened_at IS NULL;
CREATE SEQUENCE IF NOT EXISTS report_seq;
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY DEFAULT nextval('report_seq'),
    tenant VARCHAR, date_from DATE, date_to DATE,
    created_at TIMESTAMP DEFAULT current_timestamp, updated_at TIMESTAMP DEFAULT current_timestamp,
    title VARCHAR, key_points VARCHAR, narrative VARCHAR, case_ids VARCHAR, gap_ids VARCHAR
);
ALTER TABLE reports ADD COLUMN IF NOT EXISTS location VARCHAR;
-- what the analyst changed on the findings (JSON, see findings.py); key_points and case_ids are no longer used
ALTER TABLE reports ADD COLUMN IF NOT EXISTS edits VARCHAR;
CREATE SEQUENCE IF NOT EXISTS allowlist_seq;
CREATE TABLE IF NOT EXISTS allowlist (
    id INTEGER PRIMARY KEY DEFAULT nextval('allowlist_seq'),
    tenant VARCHAR NOT NULL, conditions VARCHAR NOT NULL, note VARCHAR,
    created_at TIMESTAMP, created_by VARCHAR
);
-- the analyst's follow-up action for one indicator of a case (the tool's suggestion when absent); basis_ts is the
-- newest log time when it was set, so a Block can be checked against the logs that came after
CREATE TABLE IF NOT EXISTS followups (
    case_id VARCHAR NOT NULL, kind VARCHAR NOT NULL, value VARCHAR NOT NULL,
    action VARCHAR NOT NULL, basis_ts TIMESTAMP, set_at TIMESTAMP, set_by VARCHAR,
    PRIMARY KEY (case_id, kind, value)
);
CREATE TABLE IF NOT EXISTS settings (name VARCHAR PRIMARY KEY, value VARCHAR);
CREATE TABLE IF NOT EXISTS enrichment (
    kind VARCHAR, value VARCHAR, source VARCHAR,
    fetched_at TIMESTAMP, verdict VARCHAR, summary VARCHAR, link VARCHAR, details VARCHAR, error VARCHAR,
    PRIMARY KEY (kind, value, source)
);
-- AI investigation runs (one model, one case). Tokens are summed over the run's model calls; price_* is the price
-- per 1M tokens from Settings when the run started. tool_calls, proposal (real names) and proposal_sent (as the
-- model wrote it, with aliases) are JSON.
CREATE SEQUENCE IF NOT EXISTS ai_run_seq;
CREATE TABLE IF NOT EXISTS ai_runs (
    id INTEGER PRIMARY KEY DEFAULT nextval('ai_run_seq'),
    case_id VARCHAR NOT NULL, model VARCHAR NOT NULL, status VARCHAR NOT NULL, error VARCHAR,
    started_at TIMESTAMP, finished_at TIMESTAMP, started_by VARCHAR,
    input_tokens BIGINT DEFAULT 0, output_tokens BIGINT DEFAULT 0,
    cache_write_tokens BIGINT DEFAULT 0, cache_read_tokens BIGINT DEFAULT 0,
    price_input DOUBLE, price_output DOUBLE, cost DOUBLE DEFAULT 0,
    tool_calls VARCHAR, proposal VARCHAR, proposal_sent VARCHAR
);
-- the analyst's decision on the proposal (issue #50): accepted, edited or rejected, once. decision_edits is JSON
-- field -> (from, to); decision_applied is JSON of what was set on the case. case_event_id is the newest case event
-- when the run started, to tell whether the case changed since.
ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS case_event_id INTEGER;
ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS decision VARCHAR;
ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS decided_at TIMESTAMP;
ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS decided_by VARCHAR;
ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS decision_reason VARCHAR;
ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS decision_edits VARCHAR;
ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS decision_applied VARCHAR;
-- privacy warnings of a run (issue #51), JSON list of texts: e.g. a gateway web search query with an internal value
ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS warnings VARCHAR;
-- web searches the gateway ran for a run (server-side search, billed by the provider apart from tokens)
ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS web_searches INTEGER DEFAULT 0;
-- the gateway web search requests of a run (issue #72), JSON of model, usage and cost: their tokens are also in the run's
-- token columns and their cost (at the search model's prices) in its cost
ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS search_usage VARCHAR;
-- what the run's pseudonymizer learned: JSON list of [kind, real value] (local only, never exported), and the
-- decision's reason, edits and applied as the run saw them (aliases), so the AI export (issue #53) stays
-- pseudonymized after retention purges the case's logs or the case is merged away
ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS learned VARCHAR;
ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS decision_sent VARCHAR;
-- a case event set by accepting an AI proposal carries the run's id
ALTER TABLE case_events ADD COLUMN IF NOT EXISTS ai_run INTEGER;
-- the batch a run was started in (issue #131), NULL when started from its case. A run of a batch is 'waiting' (no
-- started_at yet) until its turn, and 'skipped' (error says why) when it never started
ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS batch_id INTEGER;
-- the case's log count when the run started, to tell whether it got logs since
ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS case_log_count BIGINT;
UPDATE ai_runs SET status = 'skipped', error = 'The tool stopped before this case was investigated.' WHERE status = 'waiting';
-- a run that was going when the tool stopped will never finish
UPDATE ai_runs SET status = 'failed', error = 'The tool stopped while the run was going.' WHERE status = 'running';
"""


# One account, one spelling: "CORP\Bob", "corp\bob" and "bob@corp.example" all become "corp\bob". A UPN takes the
# first label of its domain as the prefix. Inbound logs carry "IP:port" in Source User; that is not a person (NULL).
MACROS = r"""
CREATE OR REPLACE MACRO pti_user(u) AS (
    CASE
        WHEN u IS NULL OR trim(u) = '' THEN NULL
        WHEN regexp_full_match(trim(u), '(\d{1,3}\.){3}\d{1,3}(:\d+)?|\[[0-9A-Fa-f:.]+\](:\d+)?'
                                        || '|[0-9A-Fa-f]{0,4}(:[0-9A-Fa-f]{0,4}){2,7}') THEN NULL
        WHEN contains(trim(u), '\') THEN lower(trim(u))
        WHEN contains(trim(u), '@') THEN
            lower(split_part(split_part(trim(u), '@', 2), '.', 1) || '\' || split_part(trim(u), '@', 1))
        ELSE lower(trim(u))
    END);
"""


def connect(path: Path | str) -> duckdb.DuckDBPyConnection:
    con = duckdb.connect(str(path))
    # global so cursors, which the API uses, also store current_timestamp defaults in UTC like the app clock
    con.execute("SET GLOBAL TimeZone = 'UTC'")
    con.execute(SCHEMA)
    con.execute(MACROS)
    return con
