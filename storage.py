"""SQLite storage for repositories, scan runs, and immutable finding snapshots."""
from __future__ import annotations
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB_PATH = Path("devsecops.db")

def connect(db_path: str | Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    connection = sqlite3.connect(str(db_path), timeout=20)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 20000")
    return connection

@contextmanager
def db_session(db_path: str | Path = DEFAULT_DB_PATH):
    connection = connect(db_path)
    try:
        with connection:
            yield connection
    finally:
        connection.close()

def initialize(db_path: str | Path = DEFAULT_DB_PATH) -> None:
    with db_session(db_path) as connection:
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                repository_url TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                revision TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finding_count INTEGER NOT NULL CHECK (finding_count >= 0)
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
                fingerprint TEXT NOT NULL,
                payload TEXT NOT NULL,
                UNIQUE(scan_id, fingerprint)
            );
            CREATE INDEX IF NOT EXISTS idx_scan_runs_project_id ON scan_runs(project_id, id DESC);
            CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
        """)

def latest_findings(repository_url: str, db_path: str | Path = DEFAULT_DB_PATH) -> list[dict]:
    initialize(db_path)
    with db_session(db_path) as connection:
        scan = connection.execute(
            """SELECT sr.id FROM scan_runs sr JOIN projects p ON p.id=sr.project_id
               WHERE p.repository_url=? ORDER BY sr.id DESC LIMIT 1""", (repository_url,)
        ).fetchone()
        if scan is None:
            return []
        rows = connection.execute("SELECT payload FROM findings WHERE scan_id=? ORDER BY id", (scan["id"],)).fetchall()
        return [json.loads(row["payload"]) for row in rows]

def save_scan(repository_url: str, revision: str, findings: list, db_path: str | Path = DEFAULT_DB_PATH) -> None:
    initialize(db_path)
    timestamp = datetime.now(timezone.utc).isoformat()
    serialized = [finding.to_dict() for finding in findings]
    with db_session(db_path) as connection:
        connection.execute("INSERT OR IGNORE INTO projects(repository_url, created_at) VALUES (?, ?)", (repository_url, timestamp))
        project = connection.execute("SELECT id FROM projects WHERE repository_url=?", (repository_url,)).fetchone()
        cursor = connection.execute(
            "INSERT INTO scan_runs(project_id, revision, started_at, finding_count) VALUES (?, ?, ?, ?)",
            (project["id"], revision, timestamp, len(serialized))
        )
        scan_id = cursor.lastrowid
        connection.executemany(
            "INSERT INTO findings(scan_id, fingerprint, payload) VALUES (?, ?, ?)",
            [(scan_id, item["fingerprint"], json.dumps(item, ensure_ascii=False)) for item in serialized]
        )

def list_projects(db_path: str | Path = DEFAULT_DB_PATH) -> list[dict]:
    initialize(db_path)
    with db_session(db_path) as connection:
        rows = connection.execute("""
            SELECT p.repository_url, p.created_at,
              (SELECT sr.started_at FROM scan_runs sr WHERE sr.project_id=p.id ORDER BY sr.id DESC LIMIT 1) AS last_scan,
              (SELECT sr.finding_count FROM scan_runs sr WHERE sr.project_id=p.id ORDER BY sr.id DESC LIMIT 1) AS findings,
              (SELECT sr.revision FROM scan_runs sr WHERE sr.project_id=p.id ORDER BY sr.id DESC LIMIT 1) AS revision,
              (SELECT COUNT(*) FROM scan_runs sr WHERE sr.project_id=p.id) AS scan_count
            FROM projects p ORDER BY p.created_at DESC
        """).fetchall()
        return [dict(row) for row in rows]
