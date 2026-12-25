"""Local SQLite state; transactions serialize approval consumption and simulation."""

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    domain TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending','approved','rejected','consumed')),
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    approved_until REAL,
    approved_by TEXT,
    consumed_at REAL
);
CREATE TABLE IF NOT EXISTS simulated_blocklist (
    domain TEXT PRIMARY KEY,
    request_id TEXT NOT NULL REFERENCES requests(id),
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    code TEXT NOT NULL,
    request_id TEXT,
    domain TEXT
);
"""


def default_db() -> Path:
    # Override only from a trusted process launcher; MCP parameters never select paths.
    directory = os.environ.get("DOA_GATEWAY_STATE_DIR")
    base = Path(directory) if directory else Path.home() / ".diary-of-arjun" / "mcp-security-gateway"
    return base.resolve() / "gateway.sqlite3"


class Store:
    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path is not None else default_db()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def connection(self):
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self):
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    @staticmethod
    def audit(conn, *, now, actor, action, outcome, code, request_id=None, domain=None):
        conn.execute(
            "INSERT INTO audit(timestamp,actor,action,outcome,code,request_id,domain) VALUES(?,?,?,?,?,?,?)",
            (now, actor, action, outcome, code, request_id, domain),
        )

    def snapshot(self, table: str) -> list[dict]:
        # Static queries only; not used by MCP tools.
        queries = {
            "requests": "SELECT * FROM requests ORDER BY created_at DESC LIMIT 100",
            "audit": "SELECT * FROM audit ORDER BY seq DESC LIMIT 100",
            "simulated_blocklist": "SELECT * FROM simulated_blocklist ORDER BY created_at DESC LIMIT 100",
        }
        with self.connection() as conn:
            return [dict(row) for row in conn.execute(queries[table])]

    def request(self, request_id: str) -> dict | None:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
            return dict(row) if row else None
