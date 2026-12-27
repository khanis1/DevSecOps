"""SQLite persistence for scan runs and normalized findings."""
from __future__ import annotations
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(os.getenv("DATABASE_PATH", "/data/devsecops.db"))

def connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=20)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=20000")
    return db

@contextmanager
def session():
    db = connection()
    try:
        with db:
            yield db
    finally:
        db.close()

def initialize():
    with session() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS scans(
          id INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL, revision TEXT,
          created_at TEXT NOT NULL, status TEXT NOT NULL, results_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);
        CREATE TABLE IF NOT EXISTS scan_jobs(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          kind TEXT NOT NULL,
          project TEXT NOT NULL,
          status TEXT NOT NULL,
          request_json TEXT NOT NULL,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          scan_id INTEGER,
          error TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_scan_jobs_created ON scan_jobs(created_at DESC);
        """)

def save_scan(project: str, revision: str, status: str, results: list[dict]) -> int:
    initialize()
    with session() as db:
        cursor = db.execute("INSERT INTO scans(project,revision,created_at,status,results_json) VALUES(?,?,?,?,?)",
            (project, revision, datetime.now(timezone.utc).isoformat(), status, json.dumps(results)))
        return int(cursor.lastrowid)

def list_scans(limit: int = 50) -> list[dict]:
    initialize()
    limit = max(1, min(int(limit), 200))
    with session() as db:
        rows = db.execute("SELECT id,project,revision,created_at,status FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]

def get_scan(scan_id: int) -> dict | None:
    initialize()
    with session() as db:
        row = db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["results"] = json.loads(result.pop("results_json"))
        return result


def create_job(kind: str, project: str, request: dict) -> int:
    initialize()
    now = datetime.now(timezone.utc).isoformat()
    with session() as db:
        cursor = db.execute(
            "INSERT INTO scan_jobs(kind,project,status,request_json,created_at,updated_at) VALUES(?,?,?,?,?,?)",
            (kind, project, "queued", json.dumps(request), now, now),
        )
        return int(cursor.lastrowid)


def update_job(job_id: int, status: str, scan_id: int | None = None, error: str | None = None) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with session() as db:
        db.execute(
            "UPDATE scan_jobs SET status=?,updated_at=?,scan_id=COALESCE(?,scan_id),error=? WHERE id=?",
            (status, now, scan_id, error, job_id),
        )


def get_job(job_id: int) -> dict | None:
    initialize()
    with session() as db:
        row = db.execute("SELECT * FROM scan_jobs WHERE id=?", (job_id,)).fetchone()
    if row is None:
        return None
    item = dict(row)
    item["request"] = json.loads(item.pop("request_json"))
    return item


def list_jobs(limit: int = 50) -> list[dict]:
    initialize()
    limit = max(1, min(int(limit), 200))
    with session() as db:
        rows = db.execute(
            "SELECT id,kind,project,status,created_at,updated_at,scan_id,error FROM scan_jobs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def recover_interrupted_jobs() -> None:
    """Mark in-flight jobs interrupted after an API process restart."""
    now = datetime.now(timezone.utc).isoformat()
    with session() as db:
        db.execute(
            "UPDATE scan_jobs SET status='interrupted',updated_at=?,error=? WHERE status IN ('queued','running')",
            (now, "API process restarted before this scan job completed."),
        )
