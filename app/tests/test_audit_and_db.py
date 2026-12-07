from pathlib import Path

import psycopg
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.core.db import SessionLocal
from app.tests.conftest import audit_rows, login, seed_user


def seed_audit_row(make_actor):
    p = make_actor("president")
    p.post("/users", {"full_name": "Audit Target", "email": "at@clubrh.org", "password": "Str0ng-Passw0rd!",
                      "role_code": "member", "cell_id": 1})
    return p


# ───────────── Requirement 8: no application user can edit/delete audit history ─────────────
def test_api_exposes_no_write_route_for_audit(make_actor):
    p = seed_audit_row(make_actor)
    for method in ("post", "put", "patch", "delete"):
        r = getattr(p.c, method)("/api/audit-logs", headers=p.h)
        assert r.status_code == 405, method
    row = p.get("/audit-logs").json()["items"][0]
    for method in ("put", "patch", "delete"):
        assert getattr(p.c, method)(f"/api/audit-logs/{row['id']}", headers=p.h).status_code in (404, 405)


@pytest.mark.parametrize("sql", [
    "UPDATE audit_logs SET reason='tampered'",
    "DELETE FROM audit_logs",
    "TRUNCATE audit_logs",
    "UPDATE evaluations SET new_score=10",
    "DELETE FROM evaluations",
    "TRUNCATE evaluations",
    "DELETE FROM administrative_decisions",
    "DELETE FROM users",
])
def test_runtime_db_role_has_no_privilege_to_mutate_history(make_actor, owner, sql):
    seed_audit_row(make_actor)
    with SessionLocal() as s, pytest.raises(DBAPIError) as e:
        s.execute(text(sql))
    assert "permission denied" in str(e.value).lower()


@pytest.mark.parametrize("sql", [
    "UPDATE audit_logs SET reason='tampered'", "DELETE FROM audit_logs", "TRUNCATE audit_logs",
    "UPDATE evaluations SET new_score=10", "DELETE FROM evaluations", "TRUNCATE evaluations",
    "UPDATE administrative_decisions SET reason='x'", "DELETE FROM users",
])
def test_triggers_block_even_the_table_owner(make_actor, owner, sql):
    seed_audit_row(make_actor)
    owner.execute("INSERT INTO evaluations (member_id, evaluator_id, previous_score, new_score, comment) "
                  "SELECT m.id, p.id, 5, 6, 'ok' FROM users m, users p WHERE m.role_id=9 AND p.role_id=1")
    owner.execute("INSERT INTO administrative_decisions (member_id, president_id, decision_type, reason) "
                  "SELECT m.id, p.id, 'warning', 'r' FROM users m, users p WHERE m.role_id=9 AND p.role_id=1")
    with pytest.raises(psycopg.errors.IntegrityConstraintViolation) as e:
        owner.execute(sql)
    assert "forbidden" in str(e.value)


# ───────────── hash chain: tampering is detectable even by someone who bypasses the triggers ─────────────
def test_hash_chain_intact_then_detects_tampering(make_actor, owner):
    p = seed_audit_row(make_actor)
    p.get("/auth/me")
    assert p.get("/audit-logs/verify").json() == {"intact": True, "first_broken_seq": None}
    chain = owner.execute("SELECT seq, prev_hash, row_hash FROM audit_logs ORDER BY seq").fetchall()
    assert chain[0][1] == "0" * 64
    assert all(chain[i][1] == chain[i - 1][2] for i in range(1, len(chain)))
    # an attacker with superuser rights disables the trigger and rewrites history...
    victim_seq = chain[1][0]
    owner.execute("ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_immutable")
    owner.execute("UPDATE audit_logs SET reason='rewritten history' WHERE seq=%s", (victim_seq,))
    owner.execute("ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_immutable")
    # ...but the chain breaks exactly at the modified row
    assert p.get("/audit-logs/verify").json() == {"intact": False, "first_broken_seq": victim_seq}


def test_chain_stays_valid_under_concurrent_requests(make_actor):
    from concurrent.futures import ThreadPoolExecutor
    p = seed_audit_row(make_actor)
    with ThreadPoolExecutor(8) as ex:
        list(ex.map(lambda i: login(p.email), range(16)))
    assert p.get("/audit-logs/verify").json()["intact"] is True


# ───────────── audit content & access ─────────────
def test_audit_access_by_role(make_actor):
    seed_audit_row(make_actor)
    rh = make_actor("rh_manager")
    assert rh.get("/audit-logs").status_code == 200
    assert rh.get("/audit-logs/verify").status_code == 403
    for role, cell in (("member", 1), ("treasurer", None), ("coding_responsible", 1)):
        assert make_actor(role, cell_id=cell).get("/audit-logs").status_code == 403


def test_audit_filters(make_actor):
    p = seed_audit_row(make_actor)
    p.post("/users", {"full_name": "Second One", "email": "s2@clubrh.org", "password": "Str0ng-Passw0rd!",
                      "role_code": "member", "cell_id": 2})
    g = lambda q: p.get("/audit-logs?" + q).json()
    assert g("action=user.create")["total"] == 2
    assert g(f"actor_id={p.id}&action=user.create")["total"] == 2
    assert g("actor_role=president&target_type=user")["total"] >= 2
    assert g("date_from=2999-01-01T00:00:00Z")["total"] == 0
    assert g("date_to=2999-01-01T00:00:00Z")["total"] >= 2
    assert p.get("/audit-logs?actor_id=not-a-uuid").status_code == 422


def test_every_audit_record_has_required_metadata(make_actor, owner):
    p = seed_audit_row(make_actor)
    p.post("/users", {"full_name": "Meta Check", "email": "mc@clubrh.org", "password": "Str0ng-Passw0rd!",
                      "role_code": "member", "cell_id": 1}, headers={"X-Request-ID": "req-123"})
    row = owner.execute("SELECT actor_id, actor_role, action, target_type, target_id, new_values, ip_address, "
                        "request_id, created_at, row_hash FROM audit_logs WHERE action='user.create' ORDER BY seq DESC LIMIT 1").fetchone()
    assert all(v is not None for v in (row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[8], row[9]))
    assert row[7]


def test_no_credentials_ever_reach_the_audit_log(make_actor, owner, anon):
    p = seed_audit_row(make_actor)
    anon.c.post("/api/auth/login", json={"email": "at@clubrh.org", "password": "Wrong-Secret-123"})
    dump = str(owner.execute("SELECT * FROM audit_logs").fetchall()).lower()
    assert "wrong-secret-123" not in dump and "str0ng-passw0rd" not in dump and "$argon2" not in dump


def test_failed_authorization_survives_request_rollback(make_actor, owner):
    rh = make_actor("rh_manager")
    assert rh.post("/users", {"full_name": "Sneaky Bureau", "email": "sb@clubrh.org", "password": "Str0ng-Passw0rd!",
                              "role_code": "vice_president"}).status_code == 403
    d = audit_rows(owner, action="authz.denied")
    assert d and d[-1][2] == "rh_manager" and d[-1][6] == {"attempted_action": "create_account:vice_president"}
    assert owner.execute("SELECT count(*) FROM users WHERE email='sb@clubrh.org'").fetchone()[0] == 0


def test_business_change_and_audit_are_atomic(make_actor, owner, monkeypatch):
    """If the audit insert fails, the business change must roll back with it."""
    from app.services import users as svc
    monkeypatch.setattr(svc, "record_audit", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("audit down")))
    from fastapi.testclient import TestClient
    from app.main import app
    from app.tests.conftest import Actor
    rh0 = make_actor("rh_manager")
    rh = Actor(TestClient(app, raise_server_exceptions=False, cookies=dict(rh0.c.cookies)), rh0.id, rh0.email, rh0.csrf)
    r = rh.post("/users", {"full_name": "Atomic Test", "email": "atomic@clubrh.org", "password": "Str0ng-Passw0rd!",
                           "role_code": "member", "cell_id": 1})
    assert r.status_code == 500
    assert owner.execute("SELECT count(*) FROM users WHERE email='atomic@clubrh.org'").fetchone()[0] == 0


# ───────────── Requirements 3, 4, 7: scores & evaluations at the data layer ─────────────
def test_initial_score_is_5_for_members_and_bureau(owner):
    m, t = seed_user("member", cell_id=1), seed_user("treasurer")
    for u in (m, t):
        assert owner.execute("SELECT score FROM current_scores WHERE user_id=%s", (u.id,)).fetchone()[0] == 5


def test_current_score_derives_from_latest_evaluation_and_history_is_kept(owner):
    m, p = seed_user("member", cell_id=1), seed_user("president")
    for prev, new in ((5, 8), (8, 3), (3, 6.5)):
        owner.execute("INSERT INTO evaluations (member_id, evaluator_id, previous_score, new_score, comment) "
                      "VALUES (%s,%s,%s,%s,'avis')", (m.id, p.id, prev, new))
    assert float(owner.execute("SELECT score FROM current_scores WHERE user_id=%s", (m.id,)).fetchone()[0]) == 6.5
    assert owner.execute("SELECT count(*) FROM evaluations WHERE member_id=%s", (m.id,)).fetchone()[0] == 3


@pytest.mark.parametrize("prev,new,comment,why", [
    (5, 10.1, "x", "score above 10"), (5, -0.1, "x", "score below 0"), (11, 5, "x", "previous above 10"),
    (5, 6, "", "empty comment"), (5, 6, "   ", "whitespace comment"),
])
def test_evaluation_constraints(owner, prev, new, comment, why):
    m, p = seed_user("member", cell_id=1), seed_user("president")
    with pytest.raises(psycopg.errors.CheckViolation):
        owner.execute("INSERT INTO evaluations (member_id, evaluator_id, previous_score, new_score, comment) "
                      "VALUES (%s,%s,%s,%s,%s)", (m.id, p.id, prev, new, comment))


def test_boundaries_0_and_10_accepted_and_self_evaluation_blocked(owner):
    m, p = seed_user("member", cell_id=1), seed_user("president")
    for s in (0, 10):
        owner.execute("INSERT INTO evaluations (member_id, evaluator_id, previous_score, new_score, comment) "
                      "VALUES (%s,%s,5,%s,'limite')", (m.id, p.id, s))
    with pytest.raises(psycopg.errors.CheckViolation):
        owner.execute("INSERT INTO evaluations (member_id, evaluator_id, previous_score, new_score, comment) "
                      "VALUES (%s,%s,5,6,'self')", (p.id, p.id))


def test_db_enforces_org_structure(owner):
    from app.tests.conftest import seed_user as su
    with pytest.raises(Exception):
        su("member", cell_id=None)                      # member without cell
    with pytest.raises(Exception):
        su("coding_responsible", cell_id=2)             # responsible in someone else's cell
    su("president"); 
    with pytest.raises(Exception):
        su("president")                                 # second active president


def test_migration_file_matches_published_schema_sql():
    root = Path(__file__).resolve().parents[3]
    assert (root / "database" / "schema.sql").read_text() == (root / "backend" / "alembic" / "sql" / "0001_initial.sql").read_text()
