"""Where the database lives: in the project folder, so copying the project copies the data with it."""
import os
import shutil
from pathlib import Path

import duckdb

PROJECT = Path(__file__).resolve().parents[2]


def default_db() -> Path:
    """`<project>/data/pti.duckdb` (gitignored), after moving a database there from the old default, `~/.pti`.
    Without a checkout (a plain `pip install`) there is no project folder, so the old default stays."""
    old = Path.home() / ".pti" / "pti.duckdb"
    if not (PROJECT / "pyproject.toml").exists():
        return old
    db = PROJECT / "data" / "pti.duckdb"
    if old.exists():
        if db.exists():
            print(f"Note: an older database is still at {old}; it is not used. Open it with --db, or delete it.")
        else:
            _move(old, db)
            print(f"Moved the database from {old} to {db}")
    return db


def _move(old: Path, new: Path) -> None:
    try:
        with duckdb.connect(str(old)) as con:  # fails while another process has it open
            con.execute("CHECKPOINT")  # brings the changes in the .wal file into the database file
    except duckdb.Error as e:
        raise SystemExit(f"Cannot move the database {old} to {new}. If pti is still running, stop it and start "
                         f"again; to keep using the file where it is, run: pti --db \"{old}\"\n{e}") from e
    new.parent.mkdir(parents=True, exist_ok=True)
    part = new.with_name(new.name + ".part")  # an interrupted copy must not look like the database
    shutil.copy2(old, part)
    os.replace(part, new)
    old.unlink()  # last, so there is a complete database somewhere at every moment
