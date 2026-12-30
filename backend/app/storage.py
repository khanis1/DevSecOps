"""Tenant-scoped SQLAlchemy persistence for scan history and triage state."""
from __future__ import annotations
import os
from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import sessionmaker
from .db import Base, current_tenant
from .models import Scan, ScanJob, FindingState

DB_PATH = Path(os.getenv("DATABASE_PATH", "/data/devsecops.db"))
_engine_cache = {}


def _session_factory():
    url = os.getenv("DATABASE_URL")
    if not url:
        url = "sqlite:///" + str(DB_PATH)
    if url not in _engine_cache:
        options = {"pool_pre_ping": True}
        if url.startswith("sqlite"):
            options["connect_args"] = {"check_same_thread": False}
        engine = create_engine(url, **options)
        factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

        # Storage deliberately owns its engine/session factory instead of using
        # db.SessionLocal. Apply tenant context to EVERY transaction created by
        # this factory, including the new transaction SQLAlchemy opens for
        # Session.refresh() after a commit. Setting it only on the first
        # connection transaction leaves subsequent reads hidden by PostgreSQL RLS.
        @event.listens_for(factory, "after_begin")
        def _set_storage_tenant(session, transaction, connection):
            if connection.dialect.name == "postgresql":
                connection.exec_driver_sql(
                    "SELECT set_config('sentinel.tenant_id', %s, true)",
                    (current_tenant(),),
                )

        _engine_cache[url] = (engine, factory)
    return _engine_cache[url]


def initialize():
    # Production schema lifecycle is exclusively Alembic-managed. SQLite create_all
    # is retained only for isolated legacy/unit-test compatibility.
    engine, _ = _session_factory()
    if engine.dialect.name == "sqlite":
        Base.metadata.create_all(engine)


def _new_session():
    _, factory = _session_factory()
    return factory()


def save_scan(project: str, revision: str, status: str, results: list[dict]) -> int:
    initialize()
    with _new_session() as db:
        row = Scan(tenant_id=current_tenant(), project=project, revision=revision or None,
                   status=status, results=results)
        db.add(row)
        db.commit()
        db.refresh(row)
        return row.id


def list_scans(limit: int = 50) -> list[dict]:
    initialize()
    with _new_session() as db:
        rows = db.scalars(select(Scan).where(Scan.tenant_id == current_tenant())
                          .order_by(Scan.id.desc()).limit(max(1, min(int(limit), 200)))).all()
        return [{"id": r.id, "project": r.project, "revision": r.revision or "",
                 "created_at": r.created_at.isoformat(), "status": r.status,
                 "has_sbom": any(bool((x.get("artifacts") or {}).get("sbom_cyclonedx")) for x in r.results)}
                for r in rows]


def get_scan(scan_id: int) -> dict | None:
    initialize()
    with _new_session() as db:
        row = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.tenant_id == current_tenant()))
        if row is None: return None
        return {"id": row.id, "project": row.project, "revision": row.revision or "",
                "created_at": row.created_at.isoformat(), "status": row.status, "results": row.results}


def create_job(kind: str, project: str, request: dict) -> int:
    initialize()
    with _new_session() as db:
        row = ScanJob(tenant_id=current_tenant(), kind=kind, project=project,
                      status="queued", request=request)
        db.add(row); db.commit(); db.refresh(row)
        return row.id


def update_job(job_id: int, status: str, scan_id: int | None = None, error: str | None = None, task_id: str | None = None) -> None:
    terminal = {"completed", "partial", "failed", "cancelled", "rejected", "interrupted"}
    with _new_session() as db:
        row = db.scalar(select(ScanJob).where(ScanJob.id == job_id, ScanJob.tenant_id == current_tenant()))
        if row is None:
            return
        if task_id is not None:
            row.task_id = task_id
        # The dispatcher may persist its task ID after a fast worker has already
        # started or completed. Never let that late "queued" write regress state.
        if row.status in terminal:
            if row.status == status and error is not None:
                row.error = error
            db.commit()
            return
        if status == "queued" and row.status != "queued":
            db.commit()
            return
        if status == "running" and row.status not in {"queued", "running"}:
            db.commit()
            return
        row.status = status
        row.updated_at = datetime.now(timezone.utc)
        if scan_id is not None:
            row.scan_id = scan_id
        row.error = error
        db.commit()


def _job_dict(row):
    return {"id": row.id, "kind": row.kind, "project": row.project, "status": row.status,
            "request": row.request, "created_at": row.created_at.isoformat(),
            "updated_at": row.updated_at.isoformat(), "scan_id": row.scan_id, "error": row.error, "task_id": row.task_id}


def get_job(job_id: int) -> dict | None:
    initialize()
    with _new_session() as db:
        row = db.scalar(select(ScanJob).where(ScanJob.id == job_id, ScanJob.tenant_id == current_tenant()))
        return _job_dict(row) if row else None


def list_jobs(limit: int = 50) -> list[dict]:
    initialize()
    with _new_session() as db:
        rows = db.scalars(select(ScanJob).where(ScanJob.tenant_id == current_tenant())
                          .order_by(ScanJob.id.desc()).limit(max(1, min(int(limit), 200)))).all()
        return [_job_dict(row) for row in rows]


def list_findings(limit: int = 1000) -> list[dict]:
    """Build compatibility finding view from latest scan results and tenant-scoped triage."""
    initialize()
    with _new_session() as db:
        rows = db.scalars(select(Scan).where(Scan.tenant_id == current_tenant())
                          .order_by(Scan.id.desc()).limit(200)).all()
        states = {(s.project, s.finding_id): s for s in db.scalars(
            select(FindingState).where(FindingState.tenant_id == current_tenant())).all()}
    items, superseded, current = {}, set(), set()
    for row in rows:
        project = row.project
        for scanner in row.results:
            run = (project, row.revision or "", scanner.get("scanner"))
            for finding in scanner.get("findings", []):
                fid = finding.get("id")
                if not fid: continue
                key = (project, fid)
                if run not in superseded: current.add(key)
                if key not in items: items[key] = {**finding, "project": project, "last_seen_at": row.created_at.isoformat()}
            if scanner.get("status") == "completed": superseded.add(run)
    for key, item in items.items():
        state = states.get(key)
        status = state.status if state else "Open"
        if key not in current and status in ("Open", "In Progress"): status = "Resolved"
        elif key in current and status == "Resolved" and item["last_seen_at"] > state.updated_at.isoformat(): status = "Open"
        item.update({"status": status, "assignee": state.assignee if state else None,
                     "triage_note": state.note if state else None,
                     "risk_acceptance_until": state.risk_acceptance_until if state else None,
                     "updated_at": state.updated_at.isoformat() if state else None})
    return sorted(items.values(), key=lambda item: item["status"] == "Resolved")[:max(1, min(int(limit), 5000))]


def update_finding_state(project: str, finding_id: str, status: str, assignee: str | None,
                         note: str | None, risk_acceptance_until: str | None) -> dict:
    initialize()
    with _new_session() as db:
        row = db.scalar(select(FindingState).where(FindingState.tenant_id == current_tenant(),
            FindingState.project == project, FindingState.finding_id == finding_id))
        if row is None:
            row = FindingState(tenant_id=current_tenant(), project=project, finding_id=finding_id,
                               status=status, assignee=assignee, note=note,
                               risk_acceptance_until=risk_acceptance_until)
            db.add(row)
        else:
            row.status = status
            if assignee is not None: row.assignee = assignee
            if note is not None: row.note = note
            row.risk_acceptance_until = risk_acceptance_until
            row.updated_at = datetime.now(timezone.utc)
        db.commit()
        return {"project": row.project, "finding_id": row.finding_id, "status": row.status,
                "assignee": row.assignee, "note": row.note,
                "risk_acceptance_until": row.risk_acceptance_until, "updated_at": row.updated_at.isoformat()}


def create_asset(asset_type: str, identifier: str, owner_team: str | None = None,
                 environment: str | None = None, tags: dict | None = None) -> dict:
    from .models import Asset
    initialize()
    with _new_session() as db:
        row = db.scalar(select(Asset).where(Asset.tenant_id == current_tenant(),
            Asset.type == asset_type, Asset.identifier == identifier))
        now = datetime.now(timezone.utc)
        if row is None:
            row = Asset(tenant_id=current_tenant(), type=asset_type, identifier=identifier,
                        owner_team=owner_team, environment=environment, tags=tags or {})
            db.add(row)
        else:
            # Scanner ingestion must not erase analyst-maintained asset context.
            if owner_team is not None:
                row.owner_team = owner_team
            if environment is not None:
                row.environment = environment
            if tags is not None:
                row.tags = tags
            row.last_seen = now
        db.commit()
        db.refresh(row)
        return {"id": row.id, "type": row.type, "identifier": row.identifier,
                "owner_team": row.owner_team, "environment": row.environment, "tags": row.tags,
                "first_seen": row.first_seen.isoformat(), "last_seen": row.last_seen.isoformat()}


def list_assets(limit: int = 500) -> list[dict]:
    from .models import Asset
    initialize()
    with _new_session() as db:
        rows = db.scalars(select(Asset).where(Asset.tenant_id == current_tenant())
                          .order_by(Asset.id.desc()).limit(max(1, min(int(limit), 2000)))).all()
        return [{"id": r.id, "type": r.type, "identifier": r.identifier, "owner_team": r.owner_team,
                 "environment": r.environment, "tags": r.tags, "first_seen": r.first_seen.isoformat(),
                 "last_seen": r.last_seen.isoformat()} for r in rows]


def create_normalized_finding(payload: dict) -> dict:
    from .models import Asset, Finding
    initialize()
    with _new_session() as db:
        asset = db.scalar(select(Asset).where(Asset.id == payload["asset_id"],
                                              Asset.tenant_id == current_tenant()))
        if asset is None:
            raise ValueError("Asset was not found in this tenant.")
        row = db.scalar(select(Finding).where(Finding.tenant_id == current_tenant(),
                                              Finding.fingerprint == payload["fingerprint"]))
        now = datetime.now(timezone.utc)
        if row is None:
            row = Finding(tenant_id=current_tenant(), **payload)
            db.add(row)
        else:
            # Refresh scanner-owned attributes while preserving analyst triage state.
            for field in (
                "scanner", "rule_id", "title", "description", "severity",
                "cvss_vector", "cwe", "file_path", "line", "package",
                "version", "fixed_version", "raw_evidence",
            ):
                if field in payload:
                    setattr(row, field, payload[field])
            row.last_seen = now
        db.commit()
        db.refresh(row)
        return normalized_finding_dict(row)


def normalized_finding_dict(row) -> dict:
    return {"id": row.id, "asset_id": row.asset_id, "scanner": row.scanner, "rule_id": row.rule_id,
            "title": row.title, "description": row.description, "severity": row.severity,
            "cvss_vector": row.cvss_vector, "cwe": row.cwe, "file_path": row.file_path, "line": row.line,
            "package": row.package, "version": row.version, "fixed_version": row.fixed_version,
            "first_seen": row.first_seen.isoformat(), "last_seen": row.last_seen.isoformat(),
            "status": row.status, "owner": row.owner,
            "sla_due": row.sla_due.isoformat() if row.sla_due else None,
            "raw_evidence": row.raw_evidence, "fingerprint": row.fingerprint}


def list_normalized_findings(limit: int = 1000) -> list[dict]:
    from .models import Asset, Finding, FindingState
    initialize()
    with _new_session() as db:
        rows = db.scalars(select(Finding).where(Finding.tenant_id == current_tenant())
                          .order_by(Finding.last_seen.desc()).limit(max(1, min(int(limit), 5000)))).all()
        assets = {row.id: row.identifier for row in db.scalars(
            select(Asset).where(Asset.tenant_id == current_tenant())
        ).all()}
        states = {(row.project, row.finding_id): row for row in db.scalars(
            select(FindingState).where(FindingState.tenant_id == current_tenant())
        ).all()}
        result = []
        status_map = {
            "Open": "open", "In Progress": "in_progress", "Resolved": "resolved",
            "False Positive": "false_positive", "Risk Accepted": "accepted_risk",
        }
        for row in rows:
            item = normalized_finding_dict(row)
            scanner_id = (row.raw_evidence or {}).get("id")
            project = assets.get(row.asset_id)
            state = states.get((project, scanner_id)) if project and scanner_id else None
            if state is not None:
                item["status"] = status_map.get(state.status, row.status)
                item["owner"] = state.assignee
                item["analyst_note"] = state.note
                item["risk_acceptance_until"] = state.risk_acceptance_until
            result.append(item)
        return result


def persist_finding_correlations(groups: list[dict], mark_missing_inactive: bool = True) -> dict[str, dict]:
    """Upsert active correlation groups while preserving analyst decisions."""
    from .models import FindingCorrelation
    initialize()
    now = datetime.now(timezone.utc)
    with _new_session() as db:
        existing = db.scalars(select(FindingCorrelation).where(
            FindingCorrelation.tenant_id == current_tenant()
        )).all()
        by_id = {row.correlation_id: row for row in existing}
        active_ids = set()
        for group in groups:
            correlation_id = str(group["correlation_id"])
            active_ids.add(correlation_id)
            row = by_id.get(correlation_id)
            values = {
                "asset_id": group["asset_id"],
                "correlation_key": group["correlation_key"],
                "finding_ids": group["finding_ids"],
                "scanners": group["scanners"],
                "max_risk_score": group["max_risk_score"],
                "title": group["title"],
                "active": True,
                "last_seen": now,
            }
            if row is None:
                row = FindingCorrelation(
                    tenant_id=current_tenant(),
                    correlation_id=correlation_id,
                    **values,
                )
                db.add(row)
                by_id[correlation_id] = row
            else:
                for key, value in values.items():
                    setattr(row, key, value)
                row.updated_at = now
        if mark_missing_inactive:
            for row in existing:
                if row.correlation_id not in active_ids:
                    row.active = False
                    row.updated_at = now
        db.commit()
        return {
            key: {
                "status": row.status,
                "assignee": row.assignee,
                "note": row.note,
                "active": row.active,
                "first_seen": row.first_seen.isoformat(),
                "last_seen": row.last_seen.isoformat(),
                "updated_at": row.updated_at.isoformat(),
            }
            for key, row in by_id.items()
        }


def update_finding_correlation(correlation_id: str, status: str,
                               assignee: str | None = None, note: str | None = None) -> dict | None:
    from .models import FindingCorrelation
    initialize()
    with _new_session() as db:
        row = db.scalar(select(FindingCorrelation).where(
            FindingCorrelation.tenant_id == current_tenant(),
            FindingCorrelation.correlation_id == correlation_id,
        ))
        if row is None:
            return None
        row.status = status
        if assignee is not None:
            row.assignee = assignee
        if note is not None:
            row.note = note
        row.updated_at = datetime.now(timezone.utc)
        db.commit()
        return {
            "correlation_id": row.correlation_id,
            "status": row.status,
            "assignee": row.assignee,
            "note": row.note,
            "active": row.active,
            "updated_at": row.updated_at.isoformat(),
        }


def update_asset_metadata(asset_id: int, payload: dict) -> dict | None:
    from .models import Asset
    initialize()
    with _new_session() as db:
        row = db.scalar(select(Asset).where(
            Asset.id == asset_id, Asset.tenant_id == current_tenant()
        ))
        if row is None:
            return None
        if "environment" in payload:
            row.environment = payload["environment"]
        if "owner_team" in payload:
            row.owner_team = payload["owner_team"]
        if "tags" in payload:
            row.tags = {**(row.tags or {}), **payload["tags"]}
        row.last_seen = datetime.now(timezone.utc)
        db.commit()
        db.refresh(row)
        return {
            "id": row.id, "type": row.type, "identifier": row.identifier,
            "owner_team": row.owner_team, "environment": row.environment,
            "tags": row.tags, "first_seen": row.first_seen.isoformat(),
            "last_seen": row.last_seen.isoformat(),
        }
