"""Bootstrap the first President account. Usage:
    PRESIDENT_EMAIL=... PRESIDENT_NAME="..." PRESIDENT_PASSWORD=... python -m scripts.create_president
Refuses to run if an active President already exists. Nothing is hardcoded."""
import os
import sys

from sqlalchemy import select

from app.core.db import SessionLocal
from app.core.security import hash_password
from app.models import Role, User
from app.services import auth as auth_svc
from app.services.audit import record_audit


def main() -> int:
    email, name, pw = (os.environ.get(k) for k in ("PRESIDENT_EMAIL", "PRESIDENT_NAME", "PRESIDENT_PASSWORD"))
    if not (email and name and pw):
        print("Set PRESIDENT_EMAIL, PRESIDENT_NAME and PRESIDENT_PASSWORD.", file=sys.stderr)
        return 2
    auth_svc.validate_password_policy(pw, email=email)
    with SessionLocal() as db:
        role = db.scalar(select(Role).where(Role.code == "president"))
        if db.scalar(select(User).where(User.role_id == role.id, User.status == "active")):
            print("An active President already exists; aborting.", file=sys.stderr)
            return 1
        u = User(full_name=name, email=email.strip().lower(), password_hash=hash_password(pw), role_id=role.id,
                 must_change_password=True)
        db.add(u)
        db.flush()
        record_audit(db, action="user.create", actor_id=u.id, actor_role="president", target_type="user",
                     target_id=u.id, new={"email": u.email, "role": "president", "bootstrap": True})
        db.commit()
    print(f"President created: {email}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
