from dataclasses import dataclass

from fastapi import Depends, Request
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_db
from app.core.errors import AppError
from app.core.security import constant_time_equal
from app.middleware import SAFE, limiter
from app.models import Session as DbSession, User
from app.permissions import rbac
from app.permissions.rbac import Perm
from app.services import auth as auth_svc
from app.services.audit import RequestMeta, deny, meta_from_request


@dataclass
class Auth:
    user: User
    session: DbSession


def get_meta(request: Request) -> RequestMeta:
    return meta_from_request(request)


def _authenticate(request: Request, db: Session, *, allow_pending_password_change: bool) -> Auth:
    token = request.cookies.get(get_settings().session_cookie_name)
    loaded = auth_svc.load_session(db, token) if token else None
    if not loaded:
        raise AppError(401, "not_authenticated", "Authentification requise.")
    sess, user = loaded
    if request.method not in SAFE:  # CSRF: double-submit token bound to the server-side session
        sent = request.headers.get("x-csrf-token", "")
        if not constant_time_equal(sent, sess.csrf_token):
            raise AppError(403, "csrf_failed", "Jeton CSRF manquant ou invalide.")
    if user.must_change_password and not allow_pending_password_change:
        raise AppError(403, "password_change_required", "Vous devez d'abord changer votre mot de passe.")
    if (auth_svc.now() - sess.last_seen_at).total_seconds() > 60:
        db.execute(update(DbSession).where(DbSession.id == sess.id).values(last_seen_at=auth_svc.now()))
        db.commit()
    return Auth(user, sess)


def current_auth(request: Request, db: Session = Depends(get_db)) -> Auth:
    return _authenticate(request, db, allow_pending_password_change=False)


def current_auth_pending_ok(request: Request, db: Session = Depends(get_db)) -> Auth:
    """For /auth/me, logout and change-password, reachable while a forced password change is pending."""
    return _authenticate(request, db, allow_pending_password_change=True)


def require_perm(perm: Perm):
    """Capability gate. Object-level rules are applied again inside the services."""

    def dep(request: Request, auth: Auth = Depends(current_auth)) -> Auth:
        if not rbac.has_perm(auth.user.role_code, perm):
            raise deny(auth.user, meta_from_request(request), attempted=f"{request.method} {request.url.path}")
        return auth

    return dep


def auth_rate_limit(request: Request) -> None:
    ip = request.client.host if request.client else "unknown"
    if not limiter.check(f"auth:{ip}", get_settings().rate_limit_login_per_minute):
        raise AppError(429, "rate_limited", "Trop de tentatives. Réessayez dans une minute.")
