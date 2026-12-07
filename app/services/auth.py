import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import AppError, invalid
from app.core.security import (hash_password, needs_rehash, new_token, token_digest, verify_password)
from app.models import PasswordResetToken, Session as DbSession, User
from app.services.audit import RequestMeta, record_audit

log = logging.getLogger("clubrh.auth")
INVALID_CREDENTIALS = AppError(401, "invalid_credentials", "E-mail ou mot de passe incorrect.")


def now() -> datetime:
    return datetime.now(UTC)


def validate_password_policy(password: str, user_hint: User | None = None, email: str | None = None) -> None:
    s = get_settings()
    if len(password) < s.password_min_length:
        raise invalid(f"Le mot de passe doit contenir au moins {s.password_min_length} caractères.", "weak_password")
    lowered = password.lower()
    candidates = [email or (user_hint.email if user_hint else None)]
    if any(c and (lowered == c.lower() or lowered == c.split("@")[0].lower()) for c in candidates):
        raise invalid("Le mot de passe ne doit pas être identique à l'e-mail.", "weak_password")
    if len(set(password)) < 4:
        raise invalid("Le mot de passe est trop répétitif.", "weak_password")


def get_user_by_email(db: Session, email: str) -> User | None:
    return db.scalar(select(User).where(User.email == email.strip().lower()))


def revoke_all_sessions(db: Session, user_id, except_id=None) -> None:
    q = update(DbSession).where(DbSession.user_id == user_id, DbSession.revoked_at.is_(None))
    if except_id is not None:
        q = q.where(DbSession.id != except_id)
    db.execute(q.values(revoked_at=now()))


def authenticate(db: Session, email: str, password: str, meta: RequestMeta) -> tuple[User | None, str]:
    """Returns (user, "") on success or (None, reason). Always records an audit row; the caller commits.
    The client only ever sees the generic INVALID_CREDENTIALS error, whatever the internal reason."""
    s = get_settings()
    email = email.strip().lower()
    user = get_user_by_email(db, email)
    ok = verify_password(password, user.password_hash if user else None)  # constant-ish time either way
    reason = ""
    if user is None:
        reason = "unknown_account"
    elif user.locked_until and user.locked_until > now():
        reason = "locked"
    elif not ok:
        reason = "bad_password"
    elif not user.is_active:
        reason = "inactive"

    if reason:
        if user is not None and reason in ("bad_password", "locked"):
            if reason == "bad_password":
                user.failed_login_count += 1
                if user.failed_login_count >= s.max_failed_logins:
                    user.locked_until = now() + timedelta(minutes=s.lockout_minutes)
                    user.failed_login_count = 0
        record_audit(db, action="auth.login_failed", actor_id=None, target_type="user",
                     target_id=user.id if user else None, new={"email": email, "reason": reason}, meta=meta)
        return None, reason

    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now()
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    record_audit(db, action="auth.login", actor=user, target_type="user", target_id=user.id, meta=meta)
    return user, ""


def create_session(db: Session, user: User, meta: RequestMeta) -> tuple[str, DbSession]:
    s = get_settings()
    token = new_token()
    row = DbSession(
        user_id=user.id, token_hash=token_digest(token), csrf_token=new_token(),
        ip_address=meta.ip, user_agent=meta.user_agent,
        expires_at=now() + timedelta(hours=s.session_ttl_hours),
    )
    db.add(row)
    db.flush()
    return token, row


def load_session(db: Session, token: str) -> tuple[DbSession, User] | None:
    sess = db.scalar(select(DbSession).where(DbSession.token_hash == token_digest(token)))
    if not sess or sess.revoked_at or sess.expires_at <= now():
        return None
    user = db.get(User, sess.user_id)
    if not user or not user.is_active:
        return None
    return sess, user


def change_password(db: Session, user: User, current: str, new: str, session_id, meta: RequestMeta) -> None:
    if not verify_password(current, user.password_hash):
        record_audit(db, action="auth.password_change_failed", actor=user, target_type="user",
                     target_id=user.id, meta=meta)
        db.commit()  # persist the failed attempt
        raise AppError(400, "wrong_password", "Mot de passe actuel incorrect.")
    if verify_password(new, user.password_hash):
        raise invalid("Le nouveau mot de passe doit être différent de l'ancien.", "weak_password")
    validate_password_policy(new, user)
    user.password_hash = hash_password(new)
    user.must_change_password = False
    user.updated_at = now()
    revoke_all_sessions(db, user.id, except_id=session_id)
    record_audit(db, action="auth.password_change", actor=user, target_type="user", target_id=user.id, meta=meta)


def request_password_reset(db: Session, email: str, meta: RequestMeta) -> None:
    """Never reveals whether the account exists."""
    s = get_settings()
    user = get_user_by_email(db, email)
    if not user or not user.is_active:
        record_audit(db, action="auth.password_reset_request", actor_id=None,
                     new={"email": email.lower(), "known": False}, meta=meta)
        return
    db.execute(update(PasswordResetToken).where(PasswordResetToken.user_id == user.id,
                                                PasswordResetToken.used_at.is_(None)).values(used_at=now()))
    token = new_token()
    db.add(PasswordResetToken(user_id=user.id, token_hash=token_digest(token),
                              expires_at=now() + timedelta(minutes=s.reset_token_ttl_minutes)))
    record_audit(db, action="auth.password_reset_request", actor_id=user.id, actor_role=user.role_code,
                 target_type="user", target_id=user.id, meta=meta)
    if s.log_reset_links:  # dev stand-in for e-mail delivery
        log.warning("PASSWORD RESET for %s: /reset-password?token=%s", user.email, token)
    # TODO(phase 4): deliver by e-mail (SMTP) instead of logging.


def reset_password(db: Session, token: str, new_password: str, meta: RequestMeta) -> None:
    row = db.scalar(select(PasswordResetToken).where(PasswordResetToken.token_hash == token_digest(token)))
    bad = AppError(400, "invalid_token", "Lien de réinitialisation invalide ou expiré.")
    if not row or row.used_at or row.expires_at <= now():
        raise bad
    user = db.get(User, row.user_id)
    if not user or not user.is_active:
        raise bad
    validate_password_policy(new_password, user)
    user.password_hash = hash_password(new_password)
    user.must_change_password = False
    user.failed_login_count, user.locked_until, user.updated_at = 0, None, now()
    row.used_at = now()
    revoke_all_sessions(db, user.id)
    record_audit(db, action="auth.password_reset", actor_id=user.id, actor_role=user.role_code,
                 target_type="user", target_id=user.id, meta=meta)
