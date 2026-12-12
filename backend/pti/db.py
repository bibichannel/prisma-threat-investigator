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
"""


def connect(path: Path | str) -> duckdb.DuckDBPyConnection:
    con = duckdb.connect(str(path))
    con.execute(SCHEMA)
    return con
