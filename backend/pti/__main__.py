"""Start the tool: `pti` (or `python -m pti`). Opens http://127.0.0.1:8765 in the browser."""
import argparse
import threading
import webbrowser
from pathlib import Path

import uvicorn

from .app import create_app
from .location import default_db


def main() -> None:
    p = argparse.ArgumentParser(prog="pti", description="Prisma Threat Investigator (local)")
    p.add_argument("--db", help="DuckDB file (default: data/pti.duckdb in the project folder)")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--no-browser", action="store_true")
    a = p.parse_args()
    db = Path(a.db) if a.db else default_db()
    db.parent.mkdir(parents=True, exist_ok=True)
    url = f"http://127.0.0.1:{a.port}"
    if not a.no_browser:
        threading.Timer(1.5, lambda: webbrowser.open(url)).start()
    print(f"Prisma Threat Investigator: {url}  (data: {db})")
    uvicorn.run(create_app(db), host="127.0.0.1", port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
