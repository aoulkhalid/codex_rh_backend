import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.api.deps import Auth, require_perm
from app.core.db import get_db
from app.models import AuditLog
from app.permissions.rbac import Perm
from app.schemas import AuditOut, Page

# READ-ONLY by construction: there is no POST/PUT/PATCH/DELETE route, and the DB role cannot UPDATE/DELETE.
router = APIRouter(prefix="/audit-logs", tags=["audit"])


@router.get("", response_model=Page)
def list_audit(date_from: datetime | None = None, date_to: datetime | None = None, actor_id: uuid.UUID | None = None,
               actor_role: str | None = Query(None, max_length=50), action: str | None = Query(None, max_length=80),
               target_type: str | None = Query(None, max_length=50), target_id: uuid.UUID | None = None,
               page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200),
               db: Session = Depends(get_db), _: Auth = Depends(require_perm(Perm.AUDIT_READ))):
    stmt = select(AuditLog)
    for col, val in ((AuditLog.actor_id, actor_id), (AuditLog.actor_role, actor_role), (AuditLog.action, action),
                     (AuditLog.target_type, target_type), (AuditLog.target_id, target_id)):
        if val is not None:
            stmt = stmt.where(col == val)
    if date_from:
        stmt = stmt.where(AuditLog.created_at >= date_from)
    if date_to:
        stmt = stmt.where(AuditLog.created_at <= date_to)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(AuditLog.seq.desc()).limit(page_size).offset((page - 1) * page_size)).all()
    return {"items": [AuditOut.model_validate(r) for r in rows], "total": total, "page": page, "page_size": page_size}


@router.get("/verify")
def verify_chain(db: Session = Depends(get_db), _: Auth = Depends(require_perm(Perm.AUDIT_VERIFY))):
    broken = db.scalar(text("SELECT verify_audit_chain()"))
    return {"intact": broken is None, "first_broken_seq": broken}
