import os
import uuid
from pathlib import Path

os.environ.update(
    DATABASE_URL="postgresql+psycopg://clubrh_app:app_pw@localhost:5432/clubrh_test",
    MIGRATION_DATABASE_URL="postgresql+psycopg://clubrh_owner:owner_pw@localhost:5432/clubrh_test",
    ENVIRONMENT="test", COOKIE_SECURE="false", RATE_LIMIT_LOGIN_PER_MINUTE="1000", LOG_RESET_LINKS="true",
)

import psycopg
import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.db import SessionLocal, engine
from app.core.security import hash_password
from app.main import app
from app.middleware import limiter
from app.models import Role, User
from sqlalchemy import select

SCHEMA = (Path(__file__).resolve().parents[2] / "alembic" / "sql" / "0001_initial.sql").read_text()
OWNER_DSN = "postgresql://clubrh_owner:owner_pw@localhost:5432/clubrh_test"
PASSWORD = "Str0ng-Passw0rd!"


@pytest.fixture(autouse=True)
def fresh_db():
    """TRUNCATE is blocked by design, so each test rebuilds the schema from the migration SQL."""
    engine.dispose()
    with psycopg.connect(OWNER_DSN, autocommit=True) as c:
        c.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
        c.execute(SCHEMA)
    limiter.reset()
    get_settings().rate_limit_login_per_minute = 1000
    yield


@pytest.fixture
def owner():
    with psycopg.connect(OWNER_DSN, autocommit=True) as c:
        yield c


class Actor:
    def __init__(self, client: TestClient, user_id: uuid.UUID, email: str, csrf: str | None):
        self.c, self.id, self.email, self.csrf = client, user_id, email, csrf

    @property
    def h(self):
        return {"X-CSRF-Token": self.csrf} if self.csrf else {}

    def _hdr(self, kw): return {**self.h, **kw.pop("headers", {})}

    def get(self, url, **kw): return self.c.get("/api" + url, **kw)
    def post(self, url, json=None, **kw): return self.c.post("/api" + url, json=json, headers=self._hdr(kw), **kw)
    def put(self, url, json=None, **kw): return self.c.put("/api" + url, json=json, headers=self._hdr(kw), **kw)
    def patch(self, url, json=None, **kw): return self.c.patch("/api" + url, json=json, headers=self._hdr(kw), **kw)


def seed_user(role: str, *, cell_id=None, email=None, name=None, status="active", must_change=False) -> User:
    email = email or f"{role}-{uuid.uuid4().hex[:6]}@clubrh.org"
    with SessionLocal() as db:
        r = db.scalar(select(Role).where(Role.code == role))
        u = User(full_name=name or f"Test {role}", email=email, password_hash=hash_password(PASSWORD),
                 role_id=r.id, cell_id=cell_id, must_change_password=must_change)
        db.add(u); db.flush()
        if status == "inactive":
            from sqlalchemy import text
            db.execute(text("UPDATE users SET status='inactive', deactivated_at=now() WHERE id=:i"), {"i": u.id})
        db.commit()
        db.refresh(u)
        return u


def login(email: str, password: str = PASSWORD) -> Actor:
    client = TestClient(app)
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return Actor(client, uuid.UUID(r.json()["user"]["id"]), email, r.json()["csrf_token"])


@pytest.fixture
def make_actor():
    def _make(role: str, **kw) -> Actor:
        u = seed_user(role, **kw)
        return login(u.email)
    return _make


@pytest.fixture
def anon():
    return Actor(TestClient(app), uuid.uuid4(), "", None)


def audit_rows(owner, **where):
    q, args = "SELECT action, actor_id, actor_role, target_type, target_id, old_values, new_values, reason FROM audit_logs", []
    if where:
        q += " WHERE " + " AND ".join(f"{k}=%s" for k in where); args = list(where.values())
    return owner.execute(q + " ORDER BY seq", args).fetchall()
