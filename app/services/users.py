import uuid
from decimal import Decimal

from sqlalchemy import Table, MetaData, Column, Numeric, String, func, or_, select
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import AppError, conflict, invalid, not_found
from app.core.security import hash_password
from app.models import Cell, Notification, Role, User
from app.permissions import rbac
from app.permissions.rbac import Perm, RoleCode
from app.schemas import UserOut, CellOut
from app.services import auth as auth_svc
from app.services.audit import RequestMeta, deny, record_audit, snapshot_user

_md = MetaData()
current_scores = Table("current_scores", _md, Column("user_id", PG_UUID(as_uuid=True)), Column("score", Numeric(3, 1)))


def role_by_code(db: Session, code: str) -> Role:
    role = db.scalar(select(Role).where(Role.code == str(code)))
    if not role:
        raise invalid("Rôle inconnu.")
    return role


def _check_cell(db: Session, cell_id: int | None) -> None:
    if cell_id is not None and db.get(Cell, cell_id) is None:
        raise invalid("Cellule inconnue.")


def _constraint_error(e: IntegrityError) -> AppError:
    name = getattr(getattr(e.orig, "diag", None), "constraint_name", "") or ""
    if name == "uq_users_email":
        return conflict("email_taken", "Cette adresse e-mail est déjà utilisée.")
    if name == "uq_users_active_bureau_role":
        return conflict("bureau_role_taken", "Ce poste du Bureau est déjà occupé par un compte actif.")
    return invalid("Données incohérentes avec les règles de l'organisation.", "constraint_violation")


def _flush(db: Session) -> None:
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise _constraint_error(e) from e


def notify(db: Session, user_id, title: str, message: str) -> None:
    db.add(Notification(user_id=user_id, title=title, message=message))


# ───────────────────────── presentation ─────────────────────────
def scores_for(db: Session, ids: list[uuid.UUID]) -> dict[uuid.UUID, Decimal]:
    if not ids:
        return {}
    rows = db.execute(select(current_scores.c.user_id, current_scores.c.score)
                      .where(current_scores.c.user_id.in_(ids))).all()
    return {r.user_id: r.score for r in rows}


def to_out(user: User, actor: User, score: Decimal | None) -> UserOut:
    can_see = rbac.can_read_evaluations(actor, user)
    return UserOut(
        id=user.id, full_name=user.full_name, email=user.email, role_code=user.role_code,
        role_label=user.role.label_fr, is_bureau=user.role.is_bureau,
        cell=CellOut.model_validate(user.cell) if user.cell else None, status=user.status,
        current_score=score if can_see else None, must_change_password=user.must_change_password,
        created_at=user.created_at, last_login_at=user.last_login_at,
    )


def out_one(db: Session, user: User, actor: User) -> UserOut:
    return to_out(user, actor, scores_for(db, [user.id]).get(user.id))


# ───────────────────────── queries ─────────────────────────
def _like(s: str) -> str:
    return "%" + s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def list_users(db: Session, actor: User, meta: RequestMeta, *, q=None, cell_id=None, status=None,
               group="member", min_score=None, max_score=None, page=1, page_size=25):
    if group not in ("member", "bureau", "all"):
        raise invalid("Groupe invalide.")
    needed = Perm.USERS_LIST_MEMBERS if group == "member" else Perm.USERS_LIST_BUREAU  # "all" needs both -> President
    if not rbac.has_perm(actor.role_code, needed) or (
            group == "all" and not rbac.has_perm(actor.role_code, Perm.USERS_LIST_MEMBERS)):
        raise deny(actor, meta, attempted=f"list_{group}_accounts", target_type="user")
    stmt = select(User).join(Role, Role.id == User.role_id)
    if group == "member":
        stmt = stmt.where(Role.is_bureau.is_(False))
    elif group == "bureau":
        stmt = stmt.where(Role.is_bureau.is_(True))
    if q:
        stmt = stmt.where(or_(User.full_name.ilike(_like(q), escape="\\"), User.email.ilike(_like(q), escape="\\")))
    if cell_id:
        stmt = stmt.where(User.cell_id == cell_id)
    if status in ("active", "inactive"):
        stmt = stmt.where(User.status == status)
    if min_score is not None or max_score is not None:
        stmt = stmt.join(current_scores, current_scores.c.user_id == User.id)
        if min_score is not None:
            stmt = stmt.where(current_scores.c.score >= min_score)
        if max_score is not None:
            stmt = stmt.where(current_scores.c.score <= max_score)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(User.full_name).limit(page_size).offset((page - 1) * page_size)).unique().all()
    sc = scores_for(db, [u.id for u in rows])
    return {"items": [to_out(u, actor, sc.get(u.id)) for u in rows], "total": total, "page": page,
            "page_size": page_size}


def get_user(db: Session, actor: User, meta: RequestMeta, user_id: uuid.UUID) -> User:
    target = db.get(User, user_id)
    if target is None:
        raise not_found("Utilisateur")
    if not rbac.can_view_user(actor, target):
        raise deny(actor, meta, attempted="view_user", target_type="user", target_id=user_id, status=404)
    return target


# ───────────────────────── commands ─────────────────────────
def create_user(db: Session, actor: User, meta: RequestMeta, *, full_name, email, password, role_code, cell_id) -> User:
    role_code = str(role_code)
    if not rbac.can_create_account(actor.role_code, role_code):
        raise deny(actor, meta, attempted=f"create_account:{role_code}", target_type="user")
    role = role_by_code(db, role_code)
    if role_code == RoleCode.MEMBER:
        if cell_id is None:
            raise invalid("Un membre doit appartenir à une cellule.")
    elif role_code in rbac.ROLE_CELL:
        if cell_id not in (None, rbac.ROLE_CELL[RoleCode(role_code)]):
            raise invalid("Ce poste est lié à une cellule précise.")
        cell_id = rbac.ROLE_CELL[RoleCode(role_code)]
    elif cell_id is not None:
        raise invalid("Ce poste du Bureau n'est rattaché à aucune cellule.")
    _check_cell(db, cell_id)
    email = email.strip().lower()
    auth_svc.validate_password_policy(password, email=email)
    user = User(full_name=full_name, email=email, password_hash=hash_password(password), role_id=role.id,
                cell_id=cell_id, created_by=actor.id, must_change_password=True)
    db.add(user)
    _flush(db)
    db.refresh(user)
    record_audit(db, action="user.create", actor=actor, target_type="user", target_id=user.id,
                 new=snapshot_user(user), meta=meta)
    notify(db, user.id, "Bienvenue sur ClubRH",
           "Votre compte a été créé. Vous devrez changer votre mot de passe à la première connexion.")
    return user


def update_user(db: Session, actor: User, meta: RequestMeta, target: User, *, fields: dict, reason: str | None):
    if not rbac.can_update_account(actor, target):
        raise deny(actor, meta, attempted="update_user", target_type="user", target_id=target.id)
    old = snapshot_user(target)
    profile_old, profile_new = {}, {}
    if fields.get("full_name") and fields["full_name"] != target.full_name:
        profile_old["full_name"], profile_new["full_name"] = target.full_name, " ".join(fields["full_name"].split())
    if fields.get("email") and fields["email"].lower() != target.email:
        profile_old["email"], profile_new["email"] = target.email, fields["email"].strip().lower()
    cell_changed = "cell_id" in fields and fields["cell_id"] != target.cell_id
    if cell_changed:
        if target.role_code != RoleCode.MEMBER:
            raise invalid("La cellule d'un membre du Bureau est définie par son poste.")
        if fields["cell_id"] is None:
            raise invalid("Un membre doit appartenir à une cellule.")
        _check_cell(db, fields["cell_id"])
    for k, v in profile_new.items():
        setattr(target, k, v)
    if cell_changed:
        target.cell_id = fields["cell_id"]
    if not profile_new and not cell_changed:
        return target
    target.updated_at = auth_svc.now()
    _flush(db)
    db.refresh(target)
    if profile_new:
        record_audit(db, action="user.update", actor=actor, target_type="user", target_id=target.id,
                     old=profile_old, new=profile_new, reason=reason, meta=meta)
    if cell_changed:
        record_audit(db, action="user.cell_change", actor=actor, target_type="user", target_id=target.id,
                     old={"cell_id": old["cell_id"]}, new={"cell_id": target.cell_id}, reason=reason, meta=meta)
        notify(db, target.id, "Changement de cellule", f"Vous avez été affecté(e) à la cellule « {target.cell.name} ».")
    return target


def update_self(db: Session, actor: User, meta: RequestMeta, full_name: str) -> User:
    full_name = " ".join(full_name.split())
    if full_name != actor.full_name:
        old = {"full_name": actor.full_name}
        actor.full_name, actor.updated_at = full_name, auth_svc.now()
        db.flush()
        record_audit(db, action="user.update_self", actor=actor, target_type="user", target_id=actor.id,
                     old=old, new={"full_name": full_name}, meta=meta)
    return actor


def change_role(db: Session, actor: User, meta: RequestMeta, target: User, *, role_code: str, cell_id, reason: str):
    role_code = str(role_code)
    if not rbac.can_change_role(actor, target, role_code):
        raise deny(actor, meta, attempted=f"change_role:{role_code}", target_type="user", target_id=target.id)
    if role_code == target.role_code:
        raise invalid("Le compte a déjà ce rôle.")
    new_role = role_by_code(db, role_code)
    if role_code == RoleCode.MEMBER:
        if cell_id is None:
            raise invalid("Précisez la cellule du membre.")
    elif role_code in rbac.ROLE_CELL:
        if cell_id not in (None, rbac.ROLE_CELL[RoleCode(role_code)]):
            raise invalid("Ce poste est lié à une cellule précise.")
        cell_id = rbac.ROLE_CELL[RoleCode(role_code)]
    elif cell_id is not None:
        raise invalid("Ce poste du Bureau n'est rattaché à aucune cellule.")
    _check_cell(db, cell_id)
    old = snapshot_user(target)
    target.role_id, target.cell_id, target.updated_at = new_role.id, cell_id, auth_svc.now()
    _flush(db)
    db.refresh(target)
    record_audit(db, action="user.role_change", actor=actor, target_type="user", target_id=target.id,
                 old={"role": old["role"], "cell_id": old["cell_id"]},
                 new={"role": target.role_code, "cell_id": target.cell_id}, reason=reason, meta=meta)
    notify(db, target.id, "Changement de rôle", f"Votre rôle est désormais : {target.role.label_fr}.")
    return target


def set_status(db: Session, actor: User, meta: RequestMeta, target: User, *, active: bool, reason: str):
    if not rbac.can_deactivate_account(actor, target):
        raise deny(actor, meta, attempted="activate_user" if active else "deactivate_user",
                   target_type="user", target_id=target.id)
    if target.is_active == active:
        raise conflict("no_change", "Le compte est déjà dans cet état.")
    old = {"status": target.status}
    now = auth_svc.now()
    target.status = "active" if active else "inactive"
    target.deactivated_at = None if active else now
    target.updated_at = now
    if active:
        target.failed_login_count, target.locked_until = 0, None
    _flush(db)
    if not active:
        auth_svc.revoke_all_sessions(db, target.id)
    record_audit(db, action="user.activate" if active else "user.deactivate", actor=actor, target_type="user",
                 target_id=target.id, old=old, new={"status": target.status}, reason=reason, meta=meta)
    # Evaluations, tasks and audit history are untouched: accounts are never physically deleted.
    return target
