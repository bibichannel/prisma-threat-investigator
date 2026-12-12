"""Import of SLS CSV/XLSX exports into the logs table."""
from __future__ import annotations

import csv
import tempfile
from dataclasses import dataclass
from pathlib import Path

import duckdb

from . import retention
from .columns import DB_COLUMNS, REQUIRED, SLS_COLUMNS, db_name


class ImportRejected(ValueError):
    """The file cannot be imported (bad format or missing required columns)."""


@dataclass
class ImportResult:
    id: int
    tenant: str
    filename: str
    rows: int
    duplicates: int
    missing_columns: list[str]
    first_ts: str | None
    last_ts: str | None
    expired: int = 0  # rows older than the tenant's 3-month window, not imported again


def _xlsx_to_csv(src: Path, dst: Path) -> None:
    from openpyxl import load_workbook

    wb = load_workbook(src, read_only=True, data_only=True)
    ws = wb.worksheets[0]
    with dst.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        for row in ws.iter_rows(values_only=True):
            w.writerow(["" if v is None else v for v in row])


def import_file(con: duckdb.DuckDBPyConnection, path: Path, filename: str, tenant: str) -> ImportResult:
    with tempfile.TemporaryDirectory() as tmp:
        csv_path = path
        if filename.lower().endswith((".xlsx", ".xlsm")):
            csv_path = Path(tmp) / "data.csv"
            _xlsx_to_csv(path, csv_path)
        try:
            con.execute(
                "CREATE OR REPLACE TEMP TABLE staging AS SELECT * FROM read_csv(?, all_varchar=true, header=true)",
                [str(csv_path)],
            )
        except duckdb.Error as e:
            raise ImportRejected(f"Cannot read file: {e}") from e

        present = {r[0] for r in con.execute("DESCRIBE staging").fetchall()}
        missing = [c for c in SLS_COLUMNS if c not in present]
        missing_required = [c for c in REQUIRED if c in missing]
        if missing_required:
            raise ImportRejected(f"Missing required columns: {', '.join(missing_required)}")

        import_id = con.execute("INSERT INTO imports (tenant, filename) VALUES (?, ?) RETURNING id",
                                [tenant, filename]).fetchone()[0]
        select_cols = ", ".join(
            f'"{c}" AS {db_name(c)}' if c in present else f"NULL AS {db_name(c)}" for c in SLS_COLUMNS)
        con.execute(f"""
            CREATE OR REPLACE TEMP TABLE norm AS
            SELECT ?::VARCHAR AS tenant, ?::INTEGER AS import_id,
                   try_cast(replace("Time Generated", ' UTC', '') AS TIMESTAMP) AS ts,
                   {select_cols}
            FROM staging
        """, [tenant, import_id])
        con.execute("""
            ALTER TABLE norm ADD COLUMN dedup_key VARCHAR;
            UPDATE norm SET dedup_key = md5(concat_ws('|', tenant, session_id, time_generated, threat_id,
                                                     source_address, destination_address));
        """)
        total = con.execute("SELECT count(*) FROM norm").fetchone()[0]
        cols = "tenant, import_id, ts, dedup_key, " + ", ".join(DB_COLUMNS)
        first, last = con.execute("SELECT min(ts), max(ts) FROM norm").fetchone()
        edge = retention.cutoff(con, tenant)
        expired = 0
        if edge is not None:
            expired = len(con.execute("DELETE FROM norm WHERE ts < ? RETURNING 1", [edge]).fetchall())
        con.execute(f"""
            INSERT INTO logs ({cols})
            SELECT {cols} FROM (SELECT DISTINCT ON (dedup_key) * FROM norm) n
            WHERE NOT EXISTS (SELECT 1 FROM logs l WHERE l.dedup_key = n.dedup_key)
        """)
        inserted = con.execute("SELECT count(*) FROM logs WHERE import_id = ?", [import_id]).fetchone()[0]
        duplicates = total - expired - inserted
        con.execute("UPDATE imports SET rows=?, duplicates=?, expired=?, first_ts=?, last_ts=? WHERE id=?",
                    [inserted, duplicates, expired, first, last, import_id])
        con.execute("DROP TABLE staging; DROP TABLE norm;")
    return ImportResult(import_id, tenant, filename, inserted, duplicates, missing,
                        first and first.isoformat(), last and last.isoformat(), expired)
