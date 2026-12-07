import pytest

from app.tests.conftest import PASSWORD, audit_rows, login, seed_user


def new_user(role="member", cell_id=1, email="new@clubrh.org", name="Nouveau Membre"):
    return {"full_name": name, "email": email, "password": PASSWORD, "role_code": role, "cell_id": cell_id}


# ───────────── Requirement 1: only the President creates / modifies / removes Bureau accounts ─────────────
@pytest.mark.parametrize("role", ["vice_president", "treasurer", "supervisor", "coding_responsible", "media_responsible"])
def test_president_creates_every_bureau_account(make_actor, owner, role):
    p = make_actor("president")
    r = p.post("/users", new_user(role, cell_id=None, email=f"{role}@clubrh.org"))
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["is_bureau"] and "password" not in r.text.lower().replace("must_change_password", "")
    if role.endswith("_responsible"):
        assert body["cell"] is not None  # bound to its own cell automatically
    row = audit_rows(owner, action="user.create")[-1]
    assert row[1] == p.id and row[2] == "president" and row[6]["role"] == role
    assert "password" not in str(row[6]).lower()


@pytest.mark.parametrize("actor_role", ["rh_manager", "vice_president", "treasurer", "supervisor", "coding_responsible", "member"])
def test_non_president_cannot_create_bureau(make_actor, owner, actor_role):
    cell = {"coding_responsible": 1, "member": 1}.get(actor_role)
    a = make_actor(actor_role, cell_id=cell)
    r = a.post("/users", new_user("treasurer", cell_id=None))
    assert r.status_code == 403
    denied = audit_rows(owner, action="authz.denied")
    assert denied and denied[-1][1] == a.id  # failed authorization attempt is recorded


def test_rh_cannot_modify_bureau_in_any_way(make_actor, owner):
    rh = make_actor("rh_manager")
    t = seed_user("treasurer", name="Le Trésorier")
    assert rh.patch(f"/users/{t.id}", {"full_name": "Hacked"}).status_code == 404   # not even visible
    assert rh.put(f"/users/{t.id}/role", {"role_code": "member", "cell_id": 1, "reason": "test"}).status_code == 404
    assert rh.post(f"/users/{t.id}/deactivate", {"reason": "because"}).status_code == 404
    assert rh.get(f"/users/{t.id}").status_code == 404
    assert rh.get("/users?group=bureau").status_code == 403
    assert len(audit_rows(owner, action="authz.denied")) >= 5
    # untouched
    p = make_actor("president")
    assert p.get(f"/users/{t.id}").json()["full_name"] == "Le Trésorier"


def test_president_modifies_and_removes_bureau_with_reasons(make_actor, owner):
    p = make_actor("president")
    t = seed_user("treasurer", name="Ancien")
    assert p.patch(f"/users/{t.id}", {"full_name": "Nouveau Nom", "reason": "correction"}).status_code == 200
    # role change requires a reason
    assert p.put(f"/users/{t.id}/role", {"role_code": "supervisor", "reason": ""}).status_code == 422
    r = p.put(f"/users/{t.id}/role", {"role_code": "supervisor", "reason": "Réorganisation du Bureau"})
    assert r.status_code == 200 and r.json()["role_code"] == "supervisor"
    row = audit_rows(owner, action="user.role_change")[-1]
    assert row[5] == {"role": "treasurer", "cell_id": None} and row[6]["role"] == "supervisor" and row[7] == "Réorganisation du Bureau"
    assert p.post(f"/users/{t.id}/deactivate", {"reason": "Fin de mandat"}).status_code == 200


def test_one_active_holder_per_bureau_position(make_actor):
    p = make_actor("president")
    seed_user("treasurer")
    r = p.post("/users", new_user("treasurer", cell_id=None))
    assert r.status_code == 409 and r.json()["code"] == "bureau_role_taken"
    assert p.post("/users", new_user("president", cell_id=None, email="p2@clubrh.org")).status_code == 403  # no 2nd president


def test_president_cannot_lock_self_out_or_change_own_role(make_actor):
    p = make_actor("president")
    assert p.post(f"/users/{p.id}/deactivate", {"reason": "oops"}).status_code == 403
    assert p.put(f"/users/{p.id}/role", {"role_code": "member", "cell_id": 1, "reason": "oops"}).status_code == 403


def test_cell_responsible_is_bound_to_its_cell(make_actor):
    p = make_actor("president")
    assert p.post("/users", new_user("coding_responsible", cell_id=2)).status_code == 422
    assert p.post("/users", new_user("vice_president", cell_id=2, email="vp@clubrh.org")).status_code == 422


# ───────────── Requirement 2: RH Manager is the only non-President role managing ordinary members ─────────────
def test_rh_manager_full_member_lifecycle(make_actor, owner):
    rh = make_actor("rh_manager")
    r = rh.post("/users", new_user())
    assert r.status_code == 201 and r.json()["current_score"] == "5.0" and r.json()["must_change_password"] is True
    mid = r.json()["id"]
    assert rh.patch(f"/users/{mid}", {"cell_id": 3, "reason": "Demande du membre"}).json()["cell"]["id"] == 3
    assert rh.patch(f"/users/{mid}", {"full_name": "Nom Modifié"}).status_code == 200
    assert rh.post(f"/users/{mid}/deactivate", {"reason": "Inactif depuis 3 mois"}).json()["status"] == "inactive"
    assert rh.post(f"/users/{mid}/activate", {"reason": "Retour du membre"}).json()["status"] == "active"
    actions = [a[0] for a in audit_rows(owner) if a[3] == "user"]
    for expected in ("user.create", "user.cell_change", "user.update", "user.deactivate", "user.activate"):
        assert expected in actions


def test_member_needs_a_cell(make_actor):
    assert make_actor("rh_manager").post("/users", new_user(cell_id=None)).status_code == 422
    assert make_actor("president").post("/users", new_user(cell_id=99, email="b@clubrh.org")).status_code == 422


@pytest.mark.parametrize("role", ["vice_president", "treasurer", "supervisor", "media_responsible", "member"])
def test_other_roles_cannot_manage_members(make_actor, role):
    a = make_actor(role, cell_id=3 if role in ("media_responsible", "member") else None)
    m = seed_user("member", cell_id=1)
    assert a.post("/users", new_user(email="q@clubrh.org")).status_code == 403
    assert a.get("/users").status_code == 403
    assert a.get(f"/users/{m.id}").status_code == 404
    assert a.patch(f"/users/{m.id}", {"full_name": "Hack Attempt"}).status_code in (403, 404)
    assert a.post(f"/users/{m.id}/deactivate", {"reason": "nope nope"}).status_code in (403, 404)


def test_rh_cannot_change_roles_even_of_members(make_actor):
    rh = make_actor("rh_manager")
    m = seed_user("member", cell_id=1)
    r = rh.put(f"/users/{m.id}/role", {"role_code": "treasurer", "reason": "promotion"})
    assert r.status_code == 403
    assert make_actor("president").get(f"/users/{m.id}").json()["role_code"] == "member"


def test_privilege_escalation_via_create_blocked(make_actor):
    rh = make_actor("rh_manager")
    assert rh.post("/users", new_user("rh_manager", cell_id=None, email="rh2@clubrh.org")).status_code == 403
    assert rh.post("/users", new_user("president", cell_id=None, email="p3@clubrh.org")).status_code == 403


# ───────────── Requirement 9: deactivation never removes history ─────────────
def test_deactivation_keeps_history_and_blocks_access(make_actor, anon, owner):
    rh = make_actor("rh_manager")
    victim = seed_user("member", cell_id=1)
    v = login(victim.email)
    owner.execute("INSERT INTO evaluations (member_id, evaluator_id, previous_score, new_score, comment) "
                  "VALUES (%s,%s,5,7,'Très bon travail')", (victim.id, rh.id))
    assert rh.post(f"/users/{victim.id}/deactivate", {"reason": "Départ du club"}).status_code == 200
    assert v.get("/auth/me").status_code == 401  # live sessions killed immediately
    assert anon.c.post("/api/auth/login", json={"email": victim.email, "password": PASSWORD}).status_code == 401
    assert owner.execute("SELECT count(*) FROM evaluations WHERE member_id=%s", (victim.id,)).fetchone()[0] == 1
    assert owner.execute("SELECT count(*) FROM audit_logs WHERE target_id=%s", (victim.id,)).fetchone()[0] >= 1
    assert rh.get(f"/users/{victim.id}").json()["current_score"] == "7.0"  # still readable by authorised HR


def test_there_is_no_delete_endpoint(make_actor):
    p = make_actor("president")
    m = seed_user("member", cell_id=1)
    assert p.c.delete(f"/api/users/{m.id}", headers=p.h).status_code == 405


# ───────────── Visibility, IDOR, filters ─────────────
def test_member_cannot_read_other_members_and_sees_only_self(make_actor, owner):
    a = make_actor("member", cell_id=1)
    other = seed_user("member", cell_id=1)
    assert a.get(f"/users/{other.id}").status_code == 404
    assert a.get(f"/users/{a.id}").status_code == 200
    assert audit_rows(owner, action="authz.denied")


def test_rh_does_not_see_scores_of_bureau_and_list_excludes_bureau(make_actor):
    rh = make_actor("rh_manager")
    seed_user("treasurer"); seed_user("member", cell_id=1)
    items = rh.get("/users?group=member").json()["items"]
    assert items and all(not i["is_bureau"] for i in items)


def test_filters_search_and_pagination(make_actor):
    rh = make_actor("rh_manager")
    for i, (n, c) in enumerate([("Amine Alaoui", 1), ("Sara Bennani", 2), ("Yassine Idrissi", 1), ("100% Test_User", 3)]):
        seed_user("member", cell_id=c, name=n, email=f"m{i}@clubrh.org", status="inactive" if i == 2 else "active")
    g = lambda q: rh.get("/users?" + q).json()
    assert g("cell_id=1")["total"] == 2
    assert g("status=inactive")["total"] == 1
    assert g("q=sara")["items"][0]["full_name"] == "Sara Bennani"
    assert g("q=m3@")["total"] == 1
    assert g("q=%25")["total"] == 1 and g("q=_")["total"] == 1        # wildcard characters are escaped, not interpreted
    assert g("min_score=5&max_score=5")["total"] == 4
    assert g("min_score=6")["total"] == 0
    p1, p2 = g("page=1&page_size=3"), g("page=2&page_size=3")
    assert len(p1["items"]) == 3 and len(p2["items"]) == 1 and p1["total"] == 4
    assert rh.get("/users?page_size=1000").status_code == 422
    assert rh.get("/users?status=hacked").status_code == 422


def test_sql_injection_in_search_is_inert(make_actor):
    rh = make_actor("rh_manager")
    r = rh.get("/users", params={"q": "'; DROP TABLE users; --"})
    assert r.status_code == 200 and r.json()["total"] == 0
    assert rh.get("/users").status_code == 200


def test_duplicate_email_rejected(make_actor):
    rh = make_actor("rh_manager")
    assert rh.post("/users", new_user(email="dup@clubrh.org")).status_code == 201
    r = rh.post("/users", new_user(email="DUP@clubrh.org"))
    assert r.status_code == 409 and r.json()["code"] == "email_taken"


def test_weak_initial_password_rejected(make_actor):
    assert make_actor("rh_manager").post("/users", {**new_user(), "password": "abc"}).status_code == 422


def test_new_account_triggers_notification(make_actor, owner):
    make_actor("rh_manager").post("/users", new_user(email="notif@clubrh.org"))
    assert owner.execute("SELECT count(*) FROM notifications n JOIN users u ON u.id=n.user_id WHERE u.email='notif@clubrh.org'").fetchone()[0] == 1


def test_old_sessions_do_not_resurrect_after_reactivation(make_actor):
    rh = make_actor("rh_manager")
    victim = seed_user("member", cell_id=1)
    old = login(victim.email)
    rh.post(f"/users/{victim.id}/deactivate", {"reason": "Départ du club"})
    rh.post(f"/users/{victim.id}/activate", {"reason": "Retour du membre"})
    assert old.get("/auth/me").status_code == 401   # session was revoked, not merely masked by the inactive flag
    assert login(victim.email).get("/auth/me").status_code == 200
