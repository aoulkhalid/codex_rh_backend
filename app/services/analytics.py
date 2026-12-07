import csv
import io
from datetime import datetime
from decimal import Decimal

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.errors import not_found
from app.models import Cell, User
from app.permissions import rbac
from app.permissions.rbac import Perm, RoleCode
from app.services import evaluations as eval_svc
from app.services import tasks as task_svc
from app.services.audit import RequestMeta, deny, record_audit

BUCKETS = [("0–2", 0, 2), ("2–4", 2, 4), ("4–6", 4, 6), ("6–8", 6, 8), ("8–10", 8, 10.1)]


def _rows(db: Session, sql: str, **p) -> list[dict]:
    return [dict(r._mapping) for r in db.execute(text(sql), p)]


def _f(v):
    return float(v) if isinstance(v, Decimal) else v


def _clean(rows):
    return [{k: _f(v) for k, v in r.items()} for r in rows]


# ───────────────────────── club-wide numbers (President / RH Manager) ─────────────────────────
def _scope_sql(include_bureau: bool) -> str:
    return "" if include_bureau else "AND r.is_bureau = false"


def _club_stats(db: Session, include_bureau: bool, cell_id=None, date_from=None, date_to=None) -> dict:
    sc = _scope_sql(include_bureau)
    cell_cond = "AND u.cell_id = :cell" if cell_id else ""
    base = f"FROM users u JOIN roles r ON r.id=u.role_id JOIN current_scores cs ON cs.user_id=u.id WHERE true {sc} {cell_cond}"
    p = {"cell": cell_id, "df": date_from, "dt": date_to}
    totals = _rows(db, f"""SELECT count(*) total,
        count(*) FILTER (WHERE u.status='active') active, count(*) FILTER (WHERE u.status='inactive') inactive,
        count(*) FILTER (WHERE r.is_bureau) bureau, count(*) FILTER (WHERE NOT r.is_bureau) members,
        round(avg(cs.score) FILTER (WHERE u.status='active'),2) avg_score {base}""", **p)[0]
    dist = _rows(db, f"""SELECT {', '.join(f"count(*) FILTER (WHERE cs.score >= {a} AND cs.score < {b}) AS \"{lbl}\"" for lbl, a, b in BUCKETS)}
        {base} AND u.status='active'""", **p)[0]
    per_cell = _rows(db, f"""SELECT c.id, c.name, count(u.id) FILTER (WHERE NOT r.is_bureau) members,
        count(u.id) FILTER (WHERE u.status='active' AND NOT r.is_bureau) active,
        round(avg(cs.score) FILTER (WHERE u.status='active' AND NOT r.is_bureau),2) avg_score
        FROM cells c LEFT JOIN users u ON u.cell_id=c.id LEFT JOIN roles r ON r.id=u.role_id LEFT JOIN current_scores cs ON cs.user_id=u.id
        {"WHERE c.id = :cell" if cell_id else ""} GROUP BY c.id, c.name ORDER BY c.id""", **p)
    tasks = _rows(db, f"""SELECT count(*) total,
        count(*) FILTER (WHERE status='completed') completed, count(*) FILTER (WHERE status='cancelled') cancelled,
        count(*) FILTER (WHERE status IN ('pending','in_progress') AND (deadline IS NULL OR deadline >= now())) open,
        count(*) FILTER (WHERE status IN ('pending','in_progress') AND deadline < now()) overdue,
        count(*) FILTER (WHERE status='pending') pending, count(*) FILTER (WHERE status='in_progress') in_progress
        FROM tasks WHERE true {"AND cell_id = :cell" if cell_id else ""}
        {"AND created_at >= :df" if date_from else ""} {"AND created_at <= :dt" if date_to else ""}""", **p)[0]
    tasks_cells = _rows(db, f"""SELECT c.id, c.name, count(t.id) total, count(t.id) FILTER (WHERE t.status='completed') completed,
        count(t.id) FILTER (WHERE t.status IN ('pending','in_progress') AND t.deadline < now()) overdue
        FROM cells c LEFT JOIN tasks t ON t.cell_id=c.id {"AND t.created_at >= :df" if date_from else ""} {"AND t.created_at <= :dt" if date_to else ""}
        {"WHERE c.id = :cell" if cell_id else ""} GROUP BY c.id, c.name ORDER BY c.id""", **p)
    ev_scope = f"""FROM evaluations e JOIN users m ON m.id=e.member_id JOIN roles r ON r.id=m.role_id
        WHERE true {sc} {"AND m.cell_id = :cell" if cell_id else ""}
        {"AND e.created_at >= :df" if date_from else ""} {"AND e.created_at <= :dt" if date_to else ""}"""
    by_cat = _rows(db, f"""SELECT coalesce(c.label_fr, 'Sans catégorie') category, count(*) n, round(avg(e.new_score - e.previous_score),2) avg_delta
        FROM evaluations e JOIN users m ON m.id=e.member_id JOIN roles r ON r.id=m.role_id LEFT JOIN evaluation_categories c ON c.id=e.category_id
        WHERE true {sc} {"AND m.cell_id = :cell" if cell_id else ""} {"AND e.created_at >= :df" if date_from else ""} {"AND e.created_at <= :dt" if date_to else ""}
        GROUP BY 1 ORDER BY n DESC""", **p)
    weekly = _rows(db, f"""SELECT to_char(date_trunc('week', e.created_at), 'YYYY-MM-DD') week, count(*) n,
        round(avg(e.new_score),2) avg_score, count(*) FILTER (WHERE e.new_score > e.previous_score) up,
        count(*) FILTER (WHERE e.new_score < e.previous_score) down {ev_scope} GROUP BY 1 ORDER BY 1 DESC LIMIT 12""", **p)[::-1]
    ranking = f"""SELECT u.id, u.full_name, c.name cell, cs.score {base.replace('FROM users u', 'FROM users u LEFT JOIN cells c ON c.id=u.cell_id', 1)} AND u.status='active'"""
    top = _rows(db, ranking + " ORDER BY cs.score DESC, u.full_name LIMIT 5", **p)
    bottom = _rows(db, ranking + " ORDER BY cs.score ASC, u.full_name LIMIT 5", **p)
    return {"totals": _clean([totals])[0], "distribution": _clean([dist])[0], "cells": _clean(per_cell),
            "tasks": _clean([tasks])[0], "tasks_by_cell": _clean(tasks_cells), "evaluations_by_category": _clean(by_cat),
            "evaluation_trend": _clean(weekly), "top": _clean(top), "bottom": _clean(bottom)}


def overview(db: Session, actor: User, meta: RequestMeta, cell_id=None, date_from=None, date_to=None) -> dict:
    if not (rbac.has_perm(actor.role_code, Perm.REPORTS_HR) or rbac.has_perm(actor.role_code, Perm.REPORTS_ALL)):
        raise deny(actor, meta, attempted="view_reports", target_type="report")
    return _club_stats(db, rbac.has_perm(actor.role_code, Perm.REPORTS_ALL), cell_id, date_from, date_to)


# ───────────────────────── dashboards ─────────────────────────
def dashboard(db: Session, actor: User, meta: RequestMeta) -> dict:
    role = actor.role_code
    my_tasks = task_svc.list_tasks(db, actor, mine=True, page_size=6)
    if role in (RoleCode.PRESIDENT, RoleCode.RH_MANAGER):
        president = role == RoleCode.PRESIDENT
        stats = _club_stats(db, president)
        follow = _clean(_rows(db, """SELECT u.id, u.full_name, c.name cell, cs.score FROM users u JOIN roles r ON r.id=u.role_id
            JOIN current_scores cs ON cs.user_id=u.id LEFT JOIN cells c ON c.id=u.cell_id
            WHERE r.is_bureau=false AND u.status='active' AND cs.score <= 4 ORDER BY cs.score, u.full_name LIMIT 8"""))
        out = {"kind": "president" if president else "rh", "stats": stats, "follow_up": follow,
               "recent_evaluations": eval_svc.list_recent(db, actor, meta, page_size=6)["items"],
               "pending_tasks": stats["tasks"]["open"] + stats["tasks"]["overdue"]}
        if president:
            out["recent_actions"] = _clean(_rows(db, """SELECT seq, action, actor_role, target_type, created_at FROM audit_logs
                WHERE action NOT IN ('auth.login','auth.logout') ORDER BY seq DESC LIMIT 8"""))
        return out
    out = {"kind": "bureau" if rbac.is_bureau_role(role) else "member", "my_tasks": my_tasks["items"]}
    out["history"] = eval_svc.history(db, actor, meta, actor)
    if role in rbac.CELL_RESPONSIBLE_ROLES and actor.cell_id:
        out["cell"] = cell_overview(db, actor, meta, actor.cell_id)
    return out


# ───────────────────────── cells ─────────────────────────
def cell_overview(db: Session, actor: User, meta: RequestMeta, cell_id: int) -> dict:
    cell = db.get(Cell, cell_id)
    if cell is None:
        raise not_found("Cellule")
    if not rbac.can_view_cell(actor, cell_id):
        raise deny(actor, meta, attempted="view_cell", target_type="cell", status=404)
    sees_scores = rbac.has_perm(actor.role_code, Perm.EVAL_READ_MEMBERS)
    sees_contacts = sees_scores or actor.role_code in rbac.CELL_RESPONSIBLE_ROLES
    members = _clean(_rows(db, """SELECT u.id, u.full_name, u.email, u.status, cs.score FROM users u JOIN roles r ON r.id=u.role_id
        JOIN current_scores cs ON cs.user_id=u.id WHERE u.cell_id=:c AND NOT r.is_bureau ORDER BY u.full_name""", c=cell_id))
    for m in members:
        if not sees_scores:
            m["score"] = None
        if not sees_contacts:
            m["email"] = None
    resp = _rows(db, """SELECT u.id, u.full_name FROM users u JOIN roles r ON r.id=u.role_id
        WHERE u.cell_id=:c AND r.is_bureau AND u.status='active' LIMIT 1""", c=cell_id)
    stats = _club_stats(db, False, cell_id=cell_id)
    tasks = task_svc.list_tasks(db, actor, cell_id=cell_id, page_size=10)
    reports = _clean(_rows(db, """SELECT t.id, t.title, t.completion_report, t.updated_at FROM tasks t
        WHERE t.cell_id=:c AND t.completion_report IS NOT NULL ORDER BY t.updated_at DESC LIMIT 5""", c=cell_id)) if sees_contacts else []
    return {"cell": {"id": cell.id, "code": cell.code, "name": cell.name, "description": cell.description},
            "responsible": resp[0] if resp else None, "members": members,
            "stats": {"members": stats["cells"][0]["members"] if stats["cells"] else 0, "active": stats["cells"][0]["active"] if stats["cells"] else 0,
                      "avg_score": stats["cells"][0]["avg_score"] if stats["cells"] else None, "tasks": stats["tasks"]},
            "tasks": tasks["items"], "reports": reports}


# ───────────────────────── CSV exports ─────────────────────────
def _safe(v):
    """Neutralise spreadsheet formula injection."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def export_csv(db: Session, actor: User, meta: RequestMeta, kind: str) -> tuple[str, str]:
    if not rbac.has_perm(actor.role_code, Perm.REPORTS_HR):
        raise deny(actor, meta, attempted=f"export_{kind}", target_type="report")
    president = rbac.has_perm(actor.role_code, Perm.REPORTS_ALL)
    sc = "" if president else "AND r.is_bureau = false"
    if kind == "members":
        head = ["Nom", "E-mail", "Rôle", "Cellule", "Statut", "Note", "Créé le", "Dernière connexion"]
        rows = db.execute(text(f"""SELECT u.full_name, u.email, r.label_fr, c.name, u.status, cs.score, u.created_at, u.last_login_at
            FROM users u JOIN roles r ON r.id=u.role_id JOIN current_scores cs ON cs.user_id=u.id LEFT JOIN cells c ON c.id=u.cell_id
            WHERE true {sc} ORDER BY u.full_name""")).all()
    elif kind == "evaluations":
        head = ["Date", "Membre", "Évaluateur", "Note précédente", "Nouvelle note", "Catégorie", "Commentaire"]
        rows = db.execute(text(f"""SELECT e.created_at, m.full_name, ev.full_name, e.previous_score, e.new_score, k.label_fr, e.comment
            FROM evaluations e JOIN users m ON m.id=e.member_id JOIN roles r ON r.id=m.role_id JOIN users ev ON ev.id=e.evaluator_id
            LEFT JOIN evaluation_categories k ON k.id=e.category_id WHERE true {sc} ORDER BY e.seq DESC""")).all()
    elif kind == "tasks":
        head = ["Titre", "Cellule", "Priorité", "Statut", "Échéance", "Assignés", "Rapport de fin"]
        rows = db.execute(text("""SELECT t.title, c.name, t.priority,
            CASE WHEN t.status IN ('pending','in_progress') AND t.deadline < now() THEN 'overdue' ELSE t.status END, t.deadline,
            (SELECT string_agg(u.full_name, ', ') FROM task_assignments a JOIN users u ON u.id=a.user_id WHERE a.task_id=t.id), t.completion_report
            FROM tasks t LEFT JOIN cells c ON c.id=t.cell_id ORDER BY t.created_at DESC""")).all()
    else:
        raise not_found("Rapport")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(head)
    for r in rows:
        w.writerow([_safe(v) for v in r])
    record_audit(db, action="report.export", actor=actor, target_type="report", new={"report": kind, "rows": len(rows)}, meta=meta)
    return "\ufeff" + buf.getvalue(), f"clubrh-{kind}-{datetime.now().strftime('%Y%m%d')}.csv"
