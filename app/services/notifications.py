from datetime import timedelta

from sqlalchemy import exists, func, select, update
from sqlalchemy.orm import Session

from app.core.errors import not_found
from app.models import Notification, Task, TaskAssignment, User
from app.services import auth as auth_svc
from app.services.users import notify


def ensure_deadline_notifications(db: Session, user: User) -> None:
    """Lazy 'deadline' reminders (no scheduler needed): one per task and wording, created when the user opens the app."""
    now = auth_svc.now()
    tasks = db.scalars(select(Task).where(
        Task.status.in_(("pending", "in_progress")), Task.deadline.is_not(None), Task.deadline < now + timedelta(hours=48),
        exists().where(TaskAssignment.task_id == Task.id, TaskAssignment.user_id == user.id))).all()
    for t in tasks:
        overdue = t.deadline < now
        title = "Tâche en retard" if overdue else "Échéance proche"
        msg = f"« {t.title} » : échéance le {t.deadline.strftime('%d/%m/%Y %H:%M')}."
        if not db.scalar(select(exists().where(Notification.user_id == user.id, Notification.title == title,
                                               Notification.message == msg))):
            notify(db, user.id, title, msg)


def list_for(db: Session, user: User, unread_only=False, limit=50) -> dict:
    ensure_deadline_notifications(db, user)
    db.commit()
    stmt = select(Notification).where(Notification.user_id == user.id)
    if unread_only:
        stmt = stmt.where(Notification.is_read.is_(False))
    rows = db.scalars(stmt.order_by(Notification.created_at.desc()).limit(limit)).all()
    unread = db.scalar(select(func.count()).select_from(Notification).where(Notification.user_id == user.id, Notification.is_read.is_(False)))
    return {"unread": unread, "items": [{"id": n.id, "title": n.title, "message": n.message, "is_read": n.is_read,
                                         "created_at": n.created_at} for n in rows]}


def mark_read(db: Session, user: User, notif_id) -> None:
    n = db.get(Notification, notif_id)
    if n is None or n.user_id != user.id:  # IDOR guard: other people's notifications look non-existent
        raise not_found("Notification")
    n.is_read = True


def mark_all_read(db: Session, user: User) -> None:
    db.execute(update(Notification).where(Notification.user_id == user.id, Notification.is_read.is_(False)).values(is_read=True))
