"""Audit trail. Rows are produced here, inside the caller's transaction, so a business change and its audit
record commit or roll back together. The database (not this code) guarantees append-only + hash chaining."""
import uuid
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from typing import Any

from fastapi import Request
from sqlalchemy import insert
from sqlalchemy.orm import Session, object_session

from app.core.db import SessionLocal
from app.core.errors import AppError
from app.models import AuditLog

SENSITIVE_KEYS = {"password", "password_hash", "token", "token_hash", "csrf_token", "new_password", "current_password"}


@dataclass(frozen=True)
class RequestMeta:
    ip: str | None = None
    user_agent: str | None = None
    request_id: str | None = None


def meta_from_request(request: Request) -> RequestMeta:
    return RequestMeta(
        ip=request.client.host if request.client else None,
        user_agent=(request.headers.get("user-agent") or "")[:300] or None,
        request_id=getattr(request.state, "request_id", None),
    )


def _clean(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items() if k not in SENSITIVE_KEYS}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    if isinstance(value, (uuid.UUID, Decimal)):
        return str(value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return value


def snapshot_user(u) -> dict:
    """Audit-safe view of an account (never includes credentials)."""
    return {
        "full_name": u.full_name,
        "email": u.email,
        "role": u.role_code,
        "cell_id": u.cell_id,
        "status": u.status,
    }


def _values(**kw):
    return {k: (_clean(v) if v is not None else None) for k, v in kw.items()}


def record_audit(
    db: Session,
    *,
    action: str,
    actor=None,
    actor_id: uuid.UUID | None = None,
    actor_role: str | None = None,
    target_type: str | None = None,
    target_id: uuid.UUID | None = None,
    old: dict | None = None,
    new: dict | None = None,
    reason: str | None = None,
    meta: RequestMeta | None = None,
) -> None:
    """Insert one audit row in the CURRENT transaction (flushed, not committed)."""
    if actor is not None:
        actor_id, actor_role = actor.id, actor.role_code
    meta = meta or RequestMeta()
    db.execute(
        insert(AuditLog).values(
            actor_id=actor_id,
            actor_role=actor_role,
            action=action,
            target_type=target_type,
            target_id=target_id,
            reason=reason,
            ip_address=meta.ip,
            user_agent=meta.user_agent,
            request_id=meta.request_id,
            **_values(old_values=old, new_values=new),
        )
    )


def record_audit_independent(**kwargs) -> None:
    """Own transaction: used for events that must persist even though the request fails or rolls back
    (failed authorization, failed login)."""
    with SessionLocal() as s:
        record_audit(s, **kwargs)
        s.commit()


def deny(actor, meta: RequestMeta, *, attempted: str, target_type: str | None = None,
         target_id: uuid.UUID | None = None, status: int = 403) -> AppError:
    """Record a failed authorization attempt and return the error to raise.

    The request is going to fail anyway, so its transaction is rolled back FIRST: this drops half-done work and releases
    every lock (row locks and the audit hash-chain advisory lock). Without this, the independent audit transaction below
    would wait on locks held by the very request that is waiting for it (self-deadlock)."""
    actor_id, actor_role = actor.id, actor.role_code            # read before the rollback expires the instance
    session = object_session(actor)
    if session is not None:
        session.rollback()
    record_audit_independent(
        action="authz.denied", actor_id=actor_id, actor_role=actor_role, target_type=target_type, target_id=target_id,
        new={"attempted_action": attempted}, meta=meta,
    )
    if status == 404:
        return AppError(404, "not_found", "Ressource introuvable.")
    return AppError(403, "forbidden", "Vous n'avez pas la permission d'effectuer cette action.")
