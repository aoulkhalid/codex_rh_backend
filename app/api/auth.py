from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from app.api.deps import Auth, auth_rate_limit, current_auth_pending_ok, get_meta
from app.core.config import get_settings
from app.core.db import get_db
from app.core.errors import AppError
from app.schemas import (ChangePassword, ForgotPassword, LoginIn, ProfileUpdate, ResetPassword, SessionOut, UserOut)
from app.services import auth as svc
from app.services import users as users_svc
from app.services.audit import RequestMeta, record_audit

router = APIRouter(prefix="/auth", tags=["auth"])


def _set_cookie(response: Response, token: str) -> None:
    s = get_settings()
    response.set_cookie(s.session_cookie_name, token, max_age=s.session_ttl_hours * 3600, httponly=True,
                        secure=s.cookie_secure, samesite=s.cookie_samesite, path="/")


@router.post("/login", response_model=SessionOut, dependencies=[Depends(auth_rate_limit)])
def login(body: LoginIn, response: Response, db: Session = Depends(get_db), meta: RequestMeta = Depends(get_meta)):
    user, _reason = svc.authenticate(db, body.email, body.password, meta)
    if user is None:
        db.commit()  # persist the failed-login audit row and the lockout counter
        raise svc.INVALID_CREDENTIALS
    token, sess = svc.create_session(db, user, meta)
    db.commit()
    _set_cookie(response, token)
    return SessionOut(user=users_svc.out_one(db, user, user), csrf_token=sess.csrf_token)


@router.post("/logout", status_code=204)
def logout(response: Response, db: Session = Depends(get_db), auth: Auth = Depends(current_auth_pending_ok),
           meta: RequestMeta = Depends(get_meta)):
    auth.session.revoked_at = svc.now()
    record_audit(db, action="auth.logout", actor=auth.user, target_type="user", target_id=auth.user.id, meta=meta)
    db.commit()
    response.delete_cookie(get_settings().session_cookie_name, path="/")


@router.get("/me", response_model=SessionOut)
def me(db: Session = Depends(get_db), auth: Auth = Depends(current_auth_pending_ok)):
    return SessionOut(user=users_svc.out_one(db, auth.user, auth.user), csrf_token=auth.session.csrf_token)


@router.patch("/me", response_model=UserOut)
def update_me(body: ProfileUpdate, db: Session = Depends(get_db), auth: Auth = Depends(current_auth_pending_ok),
              meta: RequestMeta = Depends(get_meta)):
    user = users_svc.update_self(db, auth.user, meta, body.full_name)  # role/cell/email cannot be self-assigned
    db.commit()
    return users_svc.out_one(db, user, user)


@router.post("/change-password", status_code=204)
def change_password(body: ChangePassword, db: Session = Depends(get_db),
                    auth: Auth = Depends(current_auth_pending_ok), meta: RequestMeta = Depends(get_meta)):
    svc.change_password(db, auth.user, body.current_password, body.new_password, auth.session.id, meta)
    db.commit()


@router.post("/forgot-password", status_code=202, dependencies=[Depends(auth_rate_limit)])
def forgot_password(body: ForgotPassword, db: Session = Depends(get_db), meta: RequestMeta = Depends(get_meta)):
    svc.request_password_reset(db, body.email, meta)
    db.commit()
    return {"detail": "Si un compte correspond à cette adresse, un lien de réinitialisation a été envoyé."}


@router.post("/reset-password", status_code=204, dependencies=[Depends(auth_rate_limit)])
def reset_password(body: ResetPassword, db: Session = Depends(get_db), meta: RequestMeta = Depends(get_meta)):
    svc.reset_password(db, body.token, body.new_password, meta)
    db.commit()
