import uuid
from datetime import datetime

from sqlalchemy import exists, func, or_, select
from sqlalchemy.orm import Session

from app.core.errors import conflict, invalid, not_found
from app.models import Cell, Task, TaskAssignment, TaskComment, User
from app.permissions import rbac
from app.permissions.rbac import Perm
from app.services import auth as auth_svc
from app.services.audit import RequestMeta, deny, record_audit
from app.services.users import notify

STATUSES = ("pending", "in_progress", "completed", "cancelled")  # "overdue" is derived from the deadline
PRIORITIES = ("low", "medium", "high", "urgent")


def effective_status(t: Task) -> str:
    if t.status in ("pending", "in_progress") and t.deadline and t.deadline < auth_svc.now():
        return "overdue"
    return t.status


def _assignees(db: Session, task_id) -> list[User]:
    return list(db.scalars(select(User).join(TaskAssignment, TaskAssignment.user_id == User.id)
                           .where(TaskAssignment.task_id == task_id).order_by(User.full_name)).unique())


def _out(db: Session, t: Task, *, detail: bool = False) -> dict:
    cell = db.get(Cell, t.cell_id) if t.cell_id else None
    creator = db.get(User, t.created_by)
    assignees = _assignees(db, t.id)
    out = {"id": t.id, "title": t.title, "description": t.description, "status": t.status,
           "effective_status": effective_status(t), "priority": t.priority, "deadline": t.deadline,
           "cell": {"id": cell.id, "name": cell.name} if cell else None, "created_by": t.created_by,
           "creator_name": creator.full_name if creator else None, "created_at": t.created_at,
           "completion_report": t.completion_report,
           "assignees": [{"id": u.id, "full_name": u.full_name} for u in assignees]}
    if detail:
        rows = db.execute(select(TaskComment, User).join(User, User.id == TaskComment.author_id)
                          .where(TaskComment.task_id == t.id).order_by(TaskComment.created_at)).unique().all()
        out["comments"] = [{"id": c.id, "author_name": u.full_name, "body": c.body, "created_at": c.created_at} for c, u in rows]
    return out


def _is_assignee(db: Session, task_id, user_id) -> bool:
    return db.scalar(select(exists().where(TaskAssignment.task_id == task_id, TaskAssignment.user_id == user_id)))


def _can_read(db: Session, actor: User, t: Task) -> bool:
    return (rbac.has_perm(actor.role_code, Perm.TASKS_READ_ALL) or t.created_by == actor.id
            or (actor.cell_id is not None and t.cell_id == actor.cell_id) or _is_assignee(db, t.id, actor.id))


def _load(db: Session, actor: User, meta: RequestMeta, task_id) -> Task:
    t = db.get(Task, task_id)
    if t is None:
        raise not_found("Tâche")
    if not _can_read(db, actor, t):
        raise deny(actor, meta, attempted="view_task", target_type="task", target_id=task_id, status=404)
    return t


def _assign(db: Session, actor: User, meta: RequestMeta, t: Task, users: list[User]) -> list[User]:
    have = {u.id for u in _assignees(db, t.id)}
    added = []
    for u in users:
        if u.id in have:
            continue
        if not u.is_active:
            raise invalid(f"{u.full_name} est désactivé.")
        if not rbac.can_assign_task_to(actor, u):
            raise deny(actor, meta, attempted="assign_task", target_type="user", target_id=u.id)
        db.add(TaskAssignment(task_id=t.id, user_id=u.id, assigned_by=actor.id))
        added.append(u)
    db.flush()
    for u in added:
        notify(db, u.id, "Nouvelle tâche", f"La tâche « {t.title} » vous a été assignée.")
    if added:
        record_audit(db, action="task.assign", actor=actor, target_type="task", target_id=t.id,
                     new={"assignees": [u.id for u in added]}, meta=meta)
    return added


def create_task(db: Session, actor: User, meta: RequestMeta, *, title, description="", priority="medium", deadline=None,
                cell_id=None, assignee_ids=(), include_cell_members=True) -> dict:
    if not rbac.can_create_task_in(actor, cell_id):
        raise deny(actor, meta, attempted="create_task", target_type="task")
    if priority not in PRIORITIES:
        raise invalid("Priorité invalide.")
    if cell_id is not None and db.get(Cell, cell_id) is None:
        raise invalid("Cellule inconnue.")
    t = Task(title=title.strip(), description=description or "", priority=priority, deadline=deadline,
             cell_id=cell_id, created_by=actor.id)
    db.add(t)
    db.flush()
    users = [db.get(User, i) for i in dict.fromkeys(assignee_ids)]
    if any(u is None for u in users):
        raise not_found("Utilisateur assigné")
    if cell_id is not None and include_cell_members:
        members = db.scalars(select(User).where(User.cell_id == cell_id, User.status == "active")).unique().all()
        users += [m for m in members if m.role_code == "member" and rbac.can_assign_task_to(actor, m)]
    record_audit(db, action="task.create", actor=actor, target_type="task", target_id=t.id,
                 new={"title": t.title, "cell_id": cell_id, "priority": priority, "deadline": deadline}, meta=meta)
    _assign(db, actor, meta, t, list({u.id: u for u in users}.values()))
    return _out(db, t, detail=True)


def list_tasks(db: Session, actor: User, *, status=None, cell_id=None, mine=False, assignee_id=None, page=1, page_size=25) -> dict:
    stmt = select(Task)
    if not rbac.has_perm(actor.role_code, Perm.TASKS_READ_ALL):
        conds = [Task.created_by == actor.id,
                 exists().where(TaskAssignment.task_id == Task.id, TaskAssignment.user_id == actor.id)]
        if actor.cell_id is not None:
            conds.append(Task.cell_id == actor.cell_id)
        stmt = stmt.where(or_(*conds))
    if mine:
        stmt = stmt.where(exists().where(TaskAssignment.task_id == Task.id, TaskAssignment.user_id == actor.id))
    if assignee_id:
        stmt = stmt.where(exists().where(TaskAssignment.task_id == Task.id, TaskAssignment.user_id == assignee_id))
    if cell_id:
        stmt = stmt.where(Task.cell_id == cell_id)
    now = auth_svc.now()
    if status == "overdue":
        stmt = stmt.where(Task.status.in_(("pending", "in_progress")), Task.deadline < now)
    elif status in STATUSES:
        stmt = stmt.where(Task.status == status)
        if status in ("pending", "in_progress"):
            stmt = stmt.where(or_(Task.deadline.is_(None), Task.deadline >= now))
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(Task.deadline.asc().nulls_last(), Task.created_at.desc())
                      .limit(page_size).offset((page - 1) * page_size)).all()
    return {"items": [_out(db, t) for t in rows], "total": total, "page": page, "page_size": page_size}


def get_task(db: Session, actor: User, meta: RequestMeta, task_id) -> dict:
    return _out(db, _load(db, actor, meta, task_id), detail=True)


def update_task(db: Session, actor: User, meta: RequestMeta, task_id, fields: dict) -> dict:
    t = _load(db, actor, meta, task_id)
    if not rbac.can_manage_task(actor, t):
        raise deny(actor, meta, attempted="update_task", target_type="task", target_id=t.id)
    if "priority" in fields and fields["priority"] not in PRIORITIES:
        raise invalid("Priorité invalide.")
    old, new = {}, {}
    for k in ("title", "description", "priority", "deadline"):
        if k in fields and fields[k] != getattr(t, k):
            old[k], new[k] = getattr(t, k), fields[k]
            setattr(t, k, fields[k])
    if new:
        t.updated_at = auth_svc.now()
        db.flush()
        record_audit(db, action="task.update", actor=actor, target_type="task", target_id=t.id, old=old, new=new, meta=meta)
    return _out(db, t, detail=True)


def set_status(db: Session, actor: User, meta: RequestMeta, task_id, status: str, report: str | None) -> dict:
    t = _load(db, actor, meta, task_id)
    manager = rbac.can_manage_task(actor, t)
    if status not in STATUSES:
        raise invalid("Statut invalide (« en retard » est calculé automatiquement).")
    if not (manager or _is_assignee(db, t.id, actor.id)):
        raise deny(actor, meta, attempted="change_task_status", target_type="task", target_id=t.id)
    if status == "cancelled" and not manager:
        raise deny(actor, meta, attempted="cancel_task", target_type="task", target_id=t.id)
    if t.status in ("completed", "cancelled") and not manager:
        raise conflict("task_closed", "Cette tâche est clôturée : seul un responsable peut la rouvrir.")
    if status == t.status:
        raise conflict("no_change", "La tâche a déjà ce statut.")
    old = {"status": t.status, "completion_report": t.completion_report}
    t.status = status
    if report and report.strip():
        t.completion_report = report.strip()
    t.updated_at = auth_svc.now()
    db.flush()
    record_audit(db, action="task.status_change", actor=actor, target_type="task", target_id=t.id, old=old,
                 new={"status": status, "completion_report": t.completion_report}, meta=meta)
    for uid in {t.created_by, *[u.id for u in _assignees(db, t.id)]} - {actor.id}:
        notify(db, uid, "Statut de tâche modifié", f"« {t.title} » est maintenant : {status}.")
    return _out(db, t, detail=True)


def assign(db: Session, actor: User, meta: RequestMeta, task_id, user_ids) -> dict:
    t = _load(db, actor, meta, task_id)
    if not rbac.can_manage_task(actor, t):
        raise deny(actor, meta, attempted="assign_task", target_type="task", target_id=t.id)
    users = [db.get(User, i) for i in dict.fromkeys(user_ids)]
    if any(u is None for u in users):
        raise not_found("Utilisateur")
    _assign(db, actor, meta, t, users)
    return _out(db, t, detail=True)


def add_comment(db: Session, actor: User, meta: RequestMeta, task_id, body: str) -> dict:
    t = _load(db, actor, meta, task_id)
    if not (rbac.can_manage_task(actor, t) or _is_assignee(db, t.id, actor.id)
            or rbac.has_perm(actor.role_code, Perm.TASKS_READ_ALL)):
        raise deny(actor, meta, attempted="comment_task", target_type="task", target_id=t.id)
    if len(body.strip()) < 1:
        raise invalid("Commentaire vide.")
    db.add(TaskComment(task_id=t.id, author_id=actor.id, body=body.strip()))
    db.flush()
    for uid in {t.created_by, *[u.id for u in _assignees(db, t.id)]} - {actor.id}:
        notify(db, uid, "Nouveau commentaire", f"{actor.full_name} a commenté « {t.title} ».")
    return _out(db, t, detail=True)
