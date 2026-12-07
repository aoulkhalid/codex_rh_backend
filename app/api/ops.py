import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.api.deps import Auth, current_auth, get_meta
from app.core.db import get_db
from app.schemas.ops import (AssignIn, CommentIn, DecisionIn, EvaluationIn, ObservationIn, TaskIn, TaskStatusIn,
                             TaskUpdate)
from app.services import analytics, evaluations as ev, notifications as notif, tasks as task_svc, users as users_svc
from app.services.audit import RequestMeta

router = APIRouter(tags=["operations"])
Db, A, M = Depends(get_db), Depends(current_auth), Depends(get_meta)


# ───── evaluations ─────
@router.get("/evaluation-categories")
def categories(_: Auth = A):
    return [{"id": k, "label": v} for k, v in ev.CATEGORIES.items()]


@router.post("/evaluations", status_code=201)
def create_evaluation(body: EvaluationIn, db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    e = ev.create_evaluation(db, auth.user, meta, member_id=body.member_id, new_score=body.new_score, comment=body.comment,
                             category_id=body.category_id, task_id=body.task_id)
    db.commit()
    return {"id": e.id, "member_id": e.member_id, "previous_score": e.previous_score, "new_score": e.new_score}


@router.get("/evaluations")
def recent_evaluations(member_id: uuid.UUID | None = None, page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100),
                       db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    return ev.list_recent(db, auth.user, meta, member_id=member_id, page=page, page_size=page_size)


@router.get("/users/{user_id}/evaluations")
def user_evaluations(user_id: uuid.UUID, db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    return ev.history(db, auth.user, meta, users_svc.get_user(db, auth.user, meta, user_id) if user_id != auth.user.id else auth.user)


@router.get("/users/{user_id}/observations")
def get_observations(user_id: uuid.UUID, db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    return ev.list_observations(db, auth.user, meta, _target(db, auth, meta, user_id))


@router.post("/users/{user_id}/observations", status_code=201)
def add_observation(user_id: uuid.UUID, body: ObservationIn, db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    ev.add_observation(db, auth.user, meta, _target(db, auth, meta, user_id), body.body)
    db.commit()
    return {"detail": "Observation enregistrée."}


def _target(db, auth, meta, user_id):
    from app.core.errors import not_found
    from app.models import User
    t = db.get(User, user_id)
    if t is None:
        raise not_found("Utilisateur")
    return t


# ───── administrative decisions ─────
@router.post("/decisions", status_code=201)
def add_decision(body: DecisionIn, db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    d = ev.add_decision(db, auth.user, meta, member_id=body.member_id, decision_type=body.decision_type, reason=body.reason)
    db.commit()
    return {"id": d.id}


@router.get("/decisions")
def decisions(member_id: uuid.UUID | None = None, db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    return ev.list_decisions(db, auth.user, meta, member_id)


# ───── tasks ─────
@router.post("/tasks", status_code=201)
def create_task(body: TaskIn, db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    out = task_svc.create_task(db, auth.user, meta, title=body.title, description=body.description, priority=body.priority,
                               deadline=body.deadline, cell_id=body.cell_id, assignee_ids=body.assignee_ids,
                               include_cell_members=body.include_cell_members)
    db.commit()
    return out


@router.get("/tasks")
def list_tasks(status: str | None = Query(None, pattern="^(pending|in_progress|completed|cancelled|overdue)$"),
               cell_id: int | None = None, mine: bool = False, page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100),
               db: Session = Db, auth: Auth = A):
    return task_svc.list_tasks(db, auth.user, status=status, cell_id=cell_id, mine=mine, page=page, page_size=page_size)


@router.get("/tasks/{task_id}")
def get_task(task_id: uuid.UUID, db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    return task_svc.get_task(db, auth.user, meta, task_id)


@router.patch("/tasks/{task_id}")
def update_task(task_id: uuid.UUID, body: TaskUpdate, db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    out = task_svc.update_task(db, auth.user, meta, task_id, body.model_dump(exclude_unset=True))
    db.commit()
    return out


@router.post("/tasks/{task_id}/status")
def task_status(task_id: uuid.UUID, body: TaskStatusIn, db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    out = task_svc.set_status(db, auth.user, meta, task_id, body.status, body.report)
    db.commit()
    return out


@router.post("/tasks/{task_id}/assignees")
def task_assign(task_id: uuid.UUID, body: AssignIn, db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    out = task_svc.assign(db, auth.user, meta, task_id, body.user_ids)
    db.commit()
    return out


@router.post("/tasks/{task_id}/comments", status_code=201)
def task_comment(task_id: uuid.UUID, body: CommentIn, db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    out = task_svc.add_comment(db, auth.user, meta, task_id, body.body)
    db.commit()
    return out


# ───── notifications ─────
@router.get("/notifications")
def notifications(unread_only: bool = False, db: Session = Db, auth: Auth = A):
    return notif.list_for(db, auth.user, unread_only)


@router.post("/notifications/read-all", status_code=204)
def read_all(db: Session = Db, auth: Auth = A):
    notif.mark_all_read(db, auth.user)
    db.commit()


@router.post("/notifications/{notif_id}/read", status_code=204)
def read_one(notif_id: uuid.UUID, db: Session = Db, auth: Auth = A):
    notif.mark_read(db, auth.user, notif_id)
    db.commit()


# ───── dashboards, cells, reports ─────
@router.get("/dashboard")
def dashboard(db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    return analytics.dashboard(db, auth.user, meta)


@router.get("/cells/{cell_id}/overview")
def cell_overview(cell_id: int, db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    return analytics.cell_overview(db, auth.user, meta, cell_id)


@router.get("/reports/overview")
def report_overview(cell_id: int | None = None, date_from: datetime | None = None, date_to: datetime | None = None,
                    db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    return analytics.overview(db, auth.user, meta, cell_id, date_from, date_to)


@router.get("/reports/export/{kind}.csv")
def export(kind: str, db: Session = Db, auth: Auth = A, meta: RequestMeta = M):
    body, name = analytics.export_csv(db, auth.user, meta, kind)
    db.commit()
    return Response(body, media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{name}"'})
