import uuid
from decimal import Decimal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Auth, current_auth, get_meta
from app.core.db import get_db
from app.models import Cell, Role
from app.schemas import (CellOut, Page, RoleChange, RoleOut, StatusChange, UserCreate, UserOut, UserUpdate)
from app.services import users as svc
from app.services.audit import RequestMeta

router = APIRouter(tags=["users"])


@router.get("/meta/roles", response_model=list[RoleOut])
def roles(db: Session = Depends(get_db), _: Auth = Depends(current_auth)):
    return db.scalars(select(Role).order_by(Role.id)).all()


@router.get("/meta/cells", response_model=list[CellOut])
def cells(db: Session = Depends(get_db), _: Auth = Depends(current_auth)):
    return db.scalars(select(Cell).order_by(Cell.id)).all()


@router.get("/users", response_model=Page)
def list_users(q: str | None = Query(None, max_length=100), cell_id: int | None = None,
               status: str | None = Query(None, pattern="^(active|inactive)$"),
               group: str = Query("member", pattern="^(member|bureau|all)$"),
               min_score: Decimal | None = Query(None, ge=0, le=10), max_score: Decimal | None = Query(None, ge=0, le=10),
               page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100),
               db: Session = Depends(get_db), auth: Auth = Depends(current_auth), meta: RequestMeta = Depends(get_meta)):
    return svc.list_users(db, auth.user, meta, q=q, cell_id=cell_id, status=status, group=group,
                          min_score=min_score, max_score=max_score, page=page, page_size=page_size)


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(body: UserCreate, db: Session = Depends(get_db), auth: Auth = Depends(current_auth),
                meta: RequestMeta = Depends(get_meta)):
    user = svc.create_user(db, auth.user, meta, full_name=body.full_name, email=body.email, password=body.password,
                           role_code=body.role_code, cell_id=body.cell_id)
    db.commit()
    return svc.out_one(db, user, auth.user)


@router.get("/users/{user_id}", response_model=UserOut)
def get_user(user_id: uuid.UUID, db: Session = Depends(get_db), auth: Auth = Depends(current_auth),
             meta: RequestMeta = Depends(get_meta)):
    return svc.out_one(db, svc.get_user(db, auth.user, meta, user_id), auth.user)


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(user_id: uuid.UUID, body: UserUpdate, db: Session = Depends(get_db),
                auth: Auth = Depends(current_auth), meta: RequestMeta = Depends(get_meta)):
    target = svc.get_user(db, auth.user, meta, user_id)
    fields = body.model_dump(exclude={"reason"}, exclude_unset=True)
    svc.update_user(db, auth.user, meta, target, fields=fields, reason=body.reason)
    db.commit()
    return svc.out_one(db, target, auth.user)


@router.put("/users/{user_id}/role", response_model=UserOut)
def change_role(user_id: uuid.UUID, body: RoleChange, db: Session = Depends(get_db),
                auth: Auth = Depends(current_auth), meta: RequestMeta = Depends(get_meta)):
    target = svc.get_user(db, auth.user, meta, user_id)
    svc.change_role(db, auth.user, meta, target, role_code=body.role_code, cell_id=body.cell_id, reason=body.reason)
    db.commit()
    return svc.out_one(db, target, auth.user)


@router.post("/users/{user_id}/deactivate", response_model=UserOut)
def deactivate(user_id: uuid.UUID, body: StatusChange, db: Session = Depends(get_db),
               auth: Auth = Depends(current_auth), meta: RequestMeta = Depends(get_meta)):
    target = svc.get_user(db, auth.user, meta, user_id)
    svc.set_status(db, auth.user, meta, target, active=False, reason=body.reason)
    db.commit()
    return svc.out_one(db, target, auth.user)


@router.post("/users/{user_id}/activate", response_model=UserOut)
def activate(user_id: uuid.UUID, body: StatusChange, db: Session = Depends(get_db),
             auth: Auth = Depends(current_auth), meta: RequestMeta = Depends(get_meta)):
    target = svc.get_user(db, auth.user, meta, user_id)
    svc.set_status(db, auth.user, meta, target, active=True, reason=body.reason)
    db.commit()
    return svc.out_one(db, target, auth.user)
