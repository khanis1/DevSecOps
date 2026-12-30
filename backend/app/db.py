"""SQLAlchemy database configuration and tenant context for Sentinel."""
from __future__ import annotations
import os
from contextvars import ContextVar
from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker

_tenant_id: ContextVar[str] = ContextVar("sentinel_tenant_id", default="default")
def set_tenant(tenant_id: str): return _tenant_id.set(tenant_id)
def reset_tenant(token): _tenant_id.reset(token)
def current_tenant() -> str: return _tenant_id.get()
def database_url() -> str:
    value = os.getenv("DATABASE_URL")
    return value or "sqlite:///" + os.getenv("DATABASE_PATH", "/data/devsecops.db")
class Base(DeclarativeBase): pass
_options = {"pool_pre_ping": True}
if database_url().startswith("sqlite"): _options["connect_args"] = {"check_same_thread": False}
engine = create_engine(database_url(), **_options)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
@event.listens_for(SessionLocal, "after_begin")
def _apply_tenant_scope(session, transaction, connection):
    if connection.dialect.name == "postgresql":
        connection.exec_driver_sql("SELECT set_config('sentinel.tenant_id', %s, true)", (current_tenant(),))
