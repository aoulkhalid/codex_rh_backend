import re

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.main import app
from app.tests.conftest import PASSWORD, audit_rows, login, seed_user


def test_login_sets_hardened_cookie_and_never_leaks_secrets(anon):
    u = seed_user("member", cell_id=1)
    r = anon.c.post("/api/auth/login", json={"email": u.email.upper(), "password": PASSWORD})  # case-insensitive e-mail
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie
    body = r.text.lower()
    assert "password" not in body.replace("must_change_password", "") and "argon2" not in body
    assert r.json()["user"]["current_score"] == "5.0"  # everybody starts at 5/10


def test_generic_error_for_bad_password_unknown_user_and_inactive(anon):
    ok = seed_user("member", cell_id=1)
    ina = seed_user("member", cell_id=1, status="inactive")
    msgs = {
        anon.c.post("/api/auth/login", json={"email": ok.email, "password": "wrong-password"}).json()["detail"],
        anon.c.post("/api/auth/login", json={"email": "nobody@clubrh.org", "password": "wrong-password"}).json()["detail"],
        anon.c.post("/api/auth/login", json={"email": ina.email, "password": PASSWORD}).json()["detail"],
    }
    assert len(msgs) == 1  # no account enumeration


def test_failed_logins_audited_and_account_locks(anon, owner):
    u = seed_user("member", cell_id=1)
    for _ in range(get_settings().max_failed_logins):
        assert anon.c.post("/api/auth/login", json={"email": u.email, "password": "bad-bad-bad"}).status_code == 401
    # correct password is now refused while locked
    assert anon.c.post("/api/auth/login", json={"email": u.email, "password": PASSWORD}).status_code == 401
    rows = audit_rows(owner, action="auth.login_failed")
    assert len(rows) == 6 and rows[-1][6]["reason"] == "locked"


def test_inactive_account_cannot_log_in(anon):
    u = seed_user("member", cell_id=1, status="inactive")
    assert anon.c.post("/api/auth/login", json={"email": u.email, "password": PASSWORD}).status_code == 401


def test_unauthenticated_requests_rejected(anon):
    for path in ("/auth/me", "/users", "/audit-logs", "/meta/cells"):
        assert anon.get(path).status_code == 401


def test_csrf_token_required_on_mutations(make_actor):
    a = make_actor("president")
    r = a.c.post("/api/users", json={"full_name": "X Y", "email": "x@clubrh.org", "password": PASSWORD,
                                     "role_code": "member", "cell_id": 1})  # no header
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"
    r = a.c.post("/api/users", headers={"X-CSRF-Token": "forged"}, json={})
    assert r.status_code == 403


def test_foreign_origin_blocked(make_actor):
    a = make_actor("president")
    r = a.c.post("/api/auth/logout", headers={**a.h, "Origin": "https://evil.example"})
    assert r.status_code == 403 and r.json()["code"] == "bad_origin"


def test_logout_revokes_session_server_side(make_actor, owner):
    a = make_actor("member", cell_id=1)
    cookie = a.c.cookies.get("clubrh_session")
    assert a.post("/auth/logout").status_code == 204
    stolen = TestClient(app, cookies={"clubrh_session": cookie})
    assert stolen.get("/api/auth/me").status_code == 401  # replaying the old cookie fails
    assert audit_rows(owner, action="auth.logout")


def test_forced_password_change_blocks_everything_else(make_actor):
    a = make_actor("member", cell_id=1, must_change=True)
    assert a.get("/auth/me").status_code == 200
    r = a.get("/users")
    assert r.status_code == 403 and r.json()["code"] == "password_change_required"
    assert a.post("/auth/change-password", {"current_password": PASSWORD, "new_password": "An0ther-Str0ng-One"}).status_code == 204
    assert a.get("/auth/me").json()["user"]["must_change_password"] is False


def test_change_password_rules(make_actor, anon):
    a = make_actor("member", cell_id=1)
    assert a.post("/auth/change-password", {"current_password": "nope-nope-nope", "new_password": "An0ther-Str0ng-One"}).status_code == 400
    assert a.post("/auth/change-password", {"current_password": PASSWORD, "new_password": "short"}).status_code == 422
    assert a.post("/auth/change-password", {"current_password": PASSWORD, "new_password": PASSWORD}).status_code == 422
    assert a.post("/auth/change-password", {"current_password": PASSWORD, "new_password": "An0ther-Str0ng-One"}).status_code == 204
    assert anon.c.post("/api/auth/login", json={"email": a.email, "password": PASSWORD}).status_code == 401
    assert anon.c.post("/api/auth/login", json={"email": a.email, "password": "An0ther-Str0ng-One"}).status_code == 200


def test_password_reset_flow(anon, caplog, owner):
    u = seed_user("member", cell_id=1)
    old = login(u.email)
    with caplog.at_level("WARNING", logger="clubrh.auth"):
        r = anon.c.post("/api/auth/forgot-password", json={"email": u.email})
    assert r.status_code == 202
    token = re.search(r"token=(\S+)", caplog.text).group(1)
    # same response for unknown e-mail (no enumeration)
    assert anon.c.post("/api/auth/forgot-password", json={"email": "ghost@clubrh.org"}).json() == r.json()
    assert anon.c.post("/api/auth/reset-password", json={"token": token, "new_password": "Brand-New-Passw0rd"}).status_code == 204
    assert anon.c.post("/api/auth/reset-password", json={"token": token, "new_password": "Brand-New-Passw0rd2"}).status_code == 400  # single use
    assert old.get("/auth/me").status_code == 401  # existing sessions revoked
    assert login(u.email, "Brand-New-Passw0rd")
    # the raw token is never stored
    assert owner.execute("SELECT count(*) FROM password_reset_tokens WHERE token_hash=%s", (token,)).fetchone()[0] == 0


def test_invalid_reset_token(anon):
    assert anon.c.post("/api/auth/reset-password", json={"token": "x" * 30, "new_password": "Brand-New-Passw0rd"}).status_code == 400


def test_login_rate_limited(anon):
    get_settings().rate_limit_login_per_minute = 3
    codes = [anon.c.post("/api/auth/login", json={"email": "a@clubrh.org", "password": "x"}).status_code for _ in range(5)]
    assert codes[:3] == [401] * 3 and codes[3:] == [429] * 2


def test_self_update_cannot_change_role_or_cell(make_actor):
    a = make_actor("member", cell_id=1)
    r = a.patch("/auth/me", {"full_name": "New Name", "role_code": "president", "cell_id": 2, "email": "z@clubrh.org"})
    assert r.status_code == 200
    me = a.get("/auth/me").json()["user"]
    assert me["full_name"] == "New Name" and me["role_code"] == "member" and me["cell"]["id"] == 1 and me["email"] == a.email


def test_validation_errors_do_not_echo_passwords(anon):
    r = anon.c.post("/api/auth/login", json={"email": "not-an-email", "password": "SuperSecret123!"})
    assert r.status_code == 422 and "SuperSecret123!" not in r.text
