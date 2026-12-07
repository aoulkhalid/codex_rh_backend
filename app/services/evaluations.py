import uuid
from datetime import datetime
from decimal import ROUND_HALF_UP, Decimal

from sqlalchemy import func, select
from sqlalchemy.orm import Session, aliased

from app.core.errors import AppError, conflict, invalid, not_found
from app.models import Decision, Evaluation, Observation, Role, User
from app.permissions import rbac
from app.permissions.rbac import Perm
from app.services.audit import RequestMeta, deny, record_audit
from app.services.users import current_scores, notify, scores_for

CATEGORIES = {1: "Participation", 2: "Responsabilité", 3: "Travail d'équipe", 4: "Respect des délais",
              5: "Communication", 6: "Qualité du travail", 7: "Initiative"}
INITIAL_SCORE = Decimal("5.0")


def _score(value) -> Decimal:
    try:
        d = Decimal(str(value)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
    except Exception:
        raise invalid("Note invalide.")
    if not (Decimal("0") <= d <= Decimal("10")):
        raise invalid("La note doit être comprise entre 0 et 10.")
    return d


def create_evaluation(db: Session, actor: User, meta: RequestMeta, *, member_id: uuid.UUID, new_score, comment: str,
                      category_id: int | None = None, task_id: uuid.UUID | None = None,
                      created_at: datetime | None = None) -> Evaluation:
    target = db.get(User, member_id)
    if target is None:
        raise not_found("Utilisateur")
    # Authorize BEFORE taking the row lock: a denial writes its audit row in a separate transaction whose FK check
    # needs a KEY SHARE lock on the actor row, which would deadlock against our own FOR UPDATE (e.g. self-evaluation).
    if not rbac.can_evaluate(actor, target):
        raise deny(actor, meta, attempted="create_evaluation", target_type="user", target_id=member_id)
    # Row lock on the evaluated user serialises concurrent evaluations, so previous_score is always the real current score.
    target = db.scalars(select(User).where(User.id == member_id).with_for_update(of=User)
                        .execution_options(populate_existing=True)).unique().one()
    if not target.is_active:
        raise conflict("inactive_target", "Ce compte est désactivé : il ne peut plus être évalué.")
    comment = (comment or "").strip()
    if not comment:
        raise invalid("Un commentaire est obligatoire.", "comment_required")
    if category_id is not None and category_id not in CATEGORIES:
        raise invalid("Catégorie inconnue.")
    new = _score(new_score)
    prev = scores_for(db, [target.id]).get(target.id, INITIAL_SCORE)
    ev = Evaluation(member_id=target.id, evaluator_id=actor.id, previous_score=prev, new_score=new, comment=comment,
                    category_id=category_id, task_id=task_id)
    if created_at:
        ev.created_at = created_at
    db.add(ev)
    db.flush()
    record_audit(db, action="evaluation.create", actor=actor, target_type="user", target_id=target.id,
                 old={"score": prev}, new={"score": new, "evaluation_id": ev.id, "category_id": category_id},
                 reason=comment, meta=meta)
    if prev != new:
        direction = "augmenté" if new > prev else "diminué"
        notify(db, target.id, "Nouvelle évaluation",
               f"Votre note a {direction} : {prev} → {new}/10. Commentaire : {comment[:200]}")
    else:
        notify(db, target.id, "Nouvelle évaluation", f"Une évaluation a été ajoutée (note inchangée : {new}/10).")
    return ev


def _serialize(rows) -> list[dict]:
    out = []
    for ev, evaluator in rows:
        delta = ev.new_score - ev.previous_score
        out.append({
            "id": ev.id, "member_id": ev.member_id, "evaluator_id": ev.evaluator_id, "evaluator_name": evaluator.full_name,
            "evaluator_role": evaluator.role_code, "previous_score": ev.previous_score, "new_score": ev.new_score,
            "delta": delta, "trend": "up" if delta > 0 else "down" if delta < 0 else "flat", "comment": ev.comment,
            "category": CATEGORIES.get(ev.category_id), "task_id": ev.task_id, "created_at": ev.created_at,
        })
    return out


def history(db: Session, actor: User, meta: RequestMeta, target: User) -> dict:
    if not rbac.can_read_evaluations(actor, target):
        raise deny(actor, meta, attempted="read_evaluations", target_type="user", target_id=target.id, status=404)
    rows = db.execute(select(Evaluation, User).join(User, User.id == Evaluation.evaluator_id)
                      .where(Evaluation.member_id == target.id).order_by(Evaluation.seq.desc())).all()
    items = _serialize(rows)
    current = items[0]["new_score"] if items else INITIAL_SCORE
    deltas = [i["delta"] for i in items[:3]]
    recent = sum(deltas) if deltas else Decimal(0)
    return {"member_id": target.id, "current_score": current, "previous_score": items[0]["previous_score"] if items else None,
            "count": len(items), "trend": "up" if recent > 0 else "down" if recent < 0 else "flat",
            "series": [{"at": i["created_at"], "score": i["new_score"]} for i in reversed(items)], "items": items}


def list_recent(db: Session, actor: User, meta: RequestMeta, *, member_id=None, page=1, page_size=25) -> dict:
    can_bureau = rbac.has_perm(actor.role_code, Perm.EVAL_READ_BUREAU)
    if not (can_bureau or rbac.has_perm(actor.role_code, Perm.EVAL_READ_MEMBERS)):
        raise deny(actor, meta, attempted="list_evaluations", target_type="evaluation")
    member = aliased(User)
    base = (select(Evaluation, User, member).join(User, User.id == Evaluation.evaluator_id)
            .join(member, member.id == Evaluation.member_id).join(Role, Role.id == member.role_id))
    if not can_bureau:  # RH Manager: ordinary members only
        base = base.where(Role.is_bureau.is_(False))
    if member_id:
        base = base.where(Evaluation.member_id == member_id)
    total = db.scalar(select(func.count()).select_from(base.with_only_columns(Evaluation.id).subquery()))
    rows = db.execute(base.order_by(Evaluation.seq.desc()).limit(page_size).offset((page - 1) * page_size)).unique().all()
    items = _serialize([(e, ev) for e, ev, _m in rows])
    for item, (_e, _ev, m) in zip(items, rows):
        item["member_name"] = m.full_name
    return {"items": items, "total": total, "page": page, "page_size": page_size}


# ───────────── observations (cell responsibles) ─────────────
def add_observation(db: Session, actor: User, meta: RequestMeta, target: User, body: str) -> Observation:
    if not rbac.can_observe(actor, target):
        raise deny(actor, meta, attempted="create_observation", target_type="user", target_id=target.id)
    body = body.strip()
    if len(body) < 3:
        raise invalid("L'observation est trop courte.")
    obs = Observation(member_id=target.id, author_id=actor.id, body=body)
    db.add(obs)
    db.flush()
    record_audit(db, action="observation.create", actor=actor, target_type="user", target_id=target.id,
                 new={"observation_id": obs.id}, reason=body[:500], meta=meta)
    return obs


def list_observations(db: Session, actor: User, meta: RequestMeta, target: User) -> list[dict]:
    if not rbac.can_read_observations(actor, target):
        raise deny(actor, meta, attempted="read_observations", target_type="user", target_id=target.id, status=404)
    rows = db.execute(select(Observation, User).join(User, User.id == Observation.author_id)
                      .where(Observation.member_id == target.id).order_by(Observation.created_at.desc())).all()
    return [{"id": o.id, "author_name": a.full_name, "author_role": a.role_code, "body": o.body, "created_at": o.created_at}
            for o, a in rows]


# ───────────── administrative decisions (President) ─────────────
def add_decision(db: Session, actor: User, meta: RequestMeta, *, member_id, decision_type: str, reason: str) -> Decision:
    if not rbac.has_perm(actor.role_code, Perm.DECISIONS_MANAGE):
        raise deny(actor, meta, attempted="create_decision", target_type="user", target_id=member_id)
    target = db.get(User, member_id)
    if target is None:
        raise not_found("Utilisateur")
    if not decision_type.strip() or len(reason.strip()) < 3:
        raise invalid("Type de décision et motif obligatoires.")
    d = Decision(member_id=member_id, president_id=actor.id, decision_type=decision_type.strip(), reason=reason.strip())
    db.add(d)
    db.flush()
    record_audit(db, action="decision.create", actor=actor, target_type="user", target_id=member_id,
                 new={"decision_id": d.id, "type": d.decision_type}, reason=d.reason, meta=meta)
    notify(db, member_id, "Décision administrative", f"{d.decision_type} : {d.reason[:200]}")
    return d


def list_decisions(db: Session, actor: User, meta: RequestMeta, member_id=None) -> list[dict]:
    if not rbac.has_perm(actor.role_code, Perm.DECISIONS_MANAGE):
        raise deny(actor, meta, attempted="list_decisions", target_type="decision")
    stmt = select(Decision, User).join(User, User.id == Decision.member_id).order_by(Decision.created_at.desc()).limit(200)
    if member_id:
        stmt = stmt.where(Decision.member_id == member_id)
    return [{"id": d.id, "member_id": d.member_id, "member_name": u.full_name, "decision_type": d.decision_type,
             "reason": d.reason, "created_at": d.created_at} for d, u in db.execute(stmt).unique().all()]
