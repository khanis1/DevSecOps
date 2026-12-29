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
          error TEXT,
          stage TEXT NOT NULL DEFAULT 'Queued',
          progress INTEGER NOT NULL DEFAULT 0,
          logs_json TEXT NOT NULL DEFAULT '[]'
        );
        CREATE INDEX IF NOT EXISTS idx_scan_jobs_created ON scan_jobs(created_at DESC);
        CREATE TABLE IF NOT EXISTS finding_states(
          project TEXT NOT NULL,
          revision TEXT NOT NULL DEFAULT '',
          finding_id TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'Open',
          assignee TEXT,
          note TEXT,
          risk_acceptance_until TEXT,
          updated_at TEXT NOT NULL,
          PRIMARY KEY(project, revision, finding_id)
        );
        """)
        job_columns = {row["name"] for row in db.execute("PRAGMA table_info(scan_jobs)")}
        for name, declaration in (("stage", "TEXT NOT NULL DEFAULT 'Queued'"),
                                  ("progress", "INTEGER NOT NULL DEFAULT 0"),
                                  ("logs_json", "TEXT NOT NULL DEFAULT '[]'")):
            if name not in job_columns:
                db.execute(f"ALTER TABLE scan_jobs ADD COLUMN {name} {declaration}")
        # Migrate the previous project-wide triage key without discarding decisions.
        columns = db.execute("PRAGMA table_info(finding_states)").fetchall()
        primary_key = [row["name"] for row in sorted(columns, key=lambda item: item["pk"]) if row["pk"]]
        if primary_key != ["project", "revision", "finding_id"]:
            db.execute("ALTER TABLE finding_states RENAME TO finding_states_legacy")
            db.execute("""CREATE TABLE finding_states(
                project TEXT NOT NULL, revision TEXT NOT NULL DEFAULT '',
                finding_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Open',
                assignee TEXT, note TEXT, risk_acceptance_until TEXT,
                updated_at TEXT NOT NULL, PRIMARY KEY(project, revision, finding_id))""")
            legacy_columns = {row["name"] for row in db.execute("PRAGMA table_info(finding_states_legacy)")}
            if "revision" in legacy_columns:
                db.execute("""INSERT OR IGNORE INTO finding_states
                    (project,revision,finding_id,status,assignee,note,risk_acceptance_until,updated_at)
                    SELECT project,COALESCE(revision,''),finding_id,status,assignee,note,risk_acceptance_until,updated_at
                    FROM finding_states_legacy""")
            else:
                db.execute("""INSERT OR IGNORE INTO finding_states
                    (project,revision,finding_id,status,assignee,note,risk_acceptance_until,updated_at)
                    SELECT project,'',finding_id,status,assignee,note,risk_acceptance_until,updated_at
                    FROM finding_states_legacy""")
            db.execute("DROP TABLE finding_states_legacy")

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
        rows = db.execute("SELECT id,project,revision,created_at,status,results_json FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            results = json.loads(item.pop("results_json"))
            item["has_sbom"] = any(
                bool((result.get("artifacts") or {}).get("sbom_cyclonedx"))
                for result in results
            )
            items.append(item)
        return items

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


def update_job(job_id: int, status: str, scan_id: int | None = None, error: str | None = None,
               stage: str | None = None, progress: int | None = None, log: str | None = None) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with session() as db:
        row = db.execute("SELECT logs_json FROM scan_jobs WHERE id=?", (job_id,)).fetchone()
        logs = json.loads(row["logs_json"] or "[]") if row else []
        if log:
            logs.append({"at": now, "message": str(log)[:300]})
            logs = logs[-200:]
        db.execute(
            """UPDATE scan_jobs SET status=?,updated_at=?,scan_id=COALESCE(?,scan_id),error=?,
               stage=COALESCE(?,stage),progress=COALESCE(?,progress),logs_json=? WHERE id=?""",
            (status, now, scan_id, error, stage, progress, json.dumps(logs), job_id),
        )


def get_job(job_id: int) -> dict | None:
    initialize()
    with session() as db:
        row = db.execute("SELECT * FROM scan_jobs WHERE id=?", (job_id,)).fetchone()
    if row is None:
        return None
    item = dict(row)
    item["request"] = json.loads(item.pop("request_json"))
    item["logs"] = json.loads(item.pop("logs_json") or "[]")
    return item


def list_jobs(limit: int = 50) -> list[dict]:
    initialize()
    limit = max(1, min(int(limit), 200))
    with session() as db:
        rows = db.execute(
            "SELECT id,kind,project,status,created_at,updated_at,scan_id,error,stage,progress,logs_json FROM scan_jobs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    items = []
    for row in rows:
        item = dict(row)
        item["logs"] = json.loads(item.pop("logs_json") or "[]")
        items.append(item)
    return items


def recover_interrupted_jobs() -> None:
    """Mark in-flight jobs interrupted after an API process restart."""
    now = datetime.now(timezone.utc).isoformat()
    with session() as db:
        db.execute(
            "UPDATE scan_jobs SET status='interrupted',updated_at=?,error=? WHERE status IN ('queued','running')",
            (now, "API process restarted before this scan job completed."),
        )


def list_findings(limit: int = 1000) -> list[dict]:
    """Latest record per finding, with lifecycle state isolated by project and revision."""
    initialize()
    limit = max(1, min(int(limit), 5000))
    with session() as db:
        rows = db.execute(
            "SELECT project,revision,created_at,results_json FROM scans ORDER BY id DESC LIMIT 200"
        ).fetchall()
        states = {
            (row["project"], row["revision"] or "", row["finding_id"]): dict(row)
            for row in db.execute("SELECT * FROM finding_states").fetchall()
        }
    items, superseded, current = {}, set(), set()
    for row in rows:
        project, revision = row["project"], row["revision"] or ""
        for scanner in json.loads(row["results_json"]):
            run = (project, revision, scanner.get("scanner"))
            for finding in scanner.get("findings", []):
                finding_id = finding.get("id")
                if not finding_id:
                    continue
                key = (project, revision, finding_id)
                if run not in superseded:
                    current.add(key)
                if key not in items:
                    items[key] = {**finding, "project": project, "revision": revision,
                                  "last_seen_at": row["created_at"]}
            if scanner.get("status") == "completed":
                superseded.add(run)
    for key, item in items.items():
        state = states.get(key, {})
        status = state.get("status", "Open")
        if key not in current and status in ("Open", "In Progress"):
            status = "Resolved"
        elif key in current and status == "Resolved" and item["last_seen_at"] > state.get("updated_at", ""):
            status = "Open"
        item.update({
            "status": status, "assignee": state.get("assignee"),
            "triage_note": state.get("note"),
            "risk_acceptance_until": state.get("risk_acceptance_until"),
            "updated_at": state.get("updated_at"),
        })
    return sorted(items.values(), key=lambda item: item["status"] == "Resolved")[:limit]


def update_finding_state(
    project: str,
    finding_id: str,
    status: str,
    assignee: str | None,
    note: str | None,
    risk_acceptance_until: str | None,
    revision: str = "",
) -> dict:
    initialize()
    now = datetime.now(timezone.utc).isoformat()
    with session() as db:
        db.execute(
            """INSERT INTO finding_states(project,revision,finding_id,status,assignee,note,risk_acceptance_until,updated_at)
               VALUES(?,?,?,?,?,?,?,?)
               ON CONFLICT(project,revision,finding_id) DO UPDATE SET
                 status=excluded.status,assignee=COALESCE(excluded.assignee,finding_states.assignee),
                 note=COALESCE(excluded.note,finding_states.note),
                 risk_acceptance_until=excluded.risk_acceptance_until,updated_at=excluded.updated_at""",
            (project, revision or "", finding_id, status, assignee, note, risk_acceptance_until, now),
        )
        row = db.execute(
            "SELECT * FROM finding_states WHERE project=? AND revision=? AND finding_id=?",
            (project, revision or "", finding_id),
        ).fetchone()
    return dict(row)
