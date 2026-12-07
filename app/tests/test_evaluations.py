from concurrent.futures import ThreadPoolExecutor

import pytest

from app.tests.conftest import audit_rows, login, seed_user


def ev(a, member_id, score, comment="Bon travail", **kw):
    return a.post("/evaluations", {"member_id": str(member_id), "new_score": score, "comment": comment, **kw})


def test_president_evaluates_member_and_history_chains(make_actor):
    p = make_actor("president")
    m = seed_user("member", cell_id=1)
    r1 = ev(p, m.id, 8, category_id=1)
    assert r1.status_code == 201 and float(r1.json()["previous_score"]) == 5 and float(r1.json()["new_score"]) == 8
    r2 = ev(p, m.id, 6.5, "Baisse sur les délais", category_id=4)
    assert float(r2.json()["previous_score"]) == 8        # previous = real current score
    h = p.get(f"/users/{m.id}/evaluations").json()
    assert h["count"] == 2 and float(h["current_score"]) == 6.5 and float(h["previous_score"]) == 8
    assert [float(i["new_score"]) for i in h["items"]] == [6.5, 8]       # newest first, nothing overwritten
    assert h["items"][0]["trend"] == "down" and h["items"][1]["trend"] == "up"
    assert h["items"][0]["evaluator_name"] == "Test president" and h["items"][1]["category"] == "Participation"
    assert [float(s["score"]) for s in h["series"]] == [8, 6.5]


def test_member_reads_own_history_only_and_gets_notified(make_actor):
    p = make_actor("president")
    m = seed_user("member", cell_id=1, email="mm@clubrh.org")
    other = seed_user("member", cell_id=1)
    ev(p, m.id, 9, "Excellent")
    me = login("mm@clubrh.org")
    assert me.get(f"/users/{m.id}/evaluations").json()["items"][0]["comment"] == "Excellent"
    assert me.get(f"/users/{other.id}/evaluations").status_code == 404
    n = me.get("/notifications").json()
    assert n["unread"] >= 1 and any("5.0 → 9.0" in i["message"] for i in n["items"])
    # members cannot evaluate, not even themselves
    assert ev(me, m.id, 10, "self").status_code == 403
    assert ev(me, other.id, 1, "nope").status_code == 403


@pytest.mark.parametrize("actor_role,cell", [("vice_president", None), ("treasurer", None), ("supervisor", None),
                                             ("coding_responsible", 1), ("member", 2)])
def test_nobody_else_can_evaluate(make_actor, owner, actor_role, cell):
    a = make_actor(actor_role, cell_id=cell)
    m = seed_user("member", cell_id=1)
    assert ev(a, m.id, 9).status_code == 403
    assert audit_rows(owner, action="authz.denied")[-1][1] == a.id
    assert owner.execute("SELECT count(*) FROM evaluations").fetchone()[0] == 0


def test_rh_manager_evaluates_members_not_bureau(make_actor, owner):
    rh = make_actor("rh_manager")
    m, t = seed_user("member", cell_id=1), seed_user("treasurer")
    assert ev(rh, m.id, 7).status_code == 201
    assert ev(rh, t.id, 9).status_code == 403
    assert ev(rh, rh.id, 10).status_code == 403
    assert owner.execute("SELECT count(*) FROM evaluations WHERE member_id=%s", (t.id,)).fetchone()[0] == 0


def test_only_president_evaluates_bureau_and_not_self(make_actor):
    p = make_actor("president")
    t = seed_user("treasurer")
    assert ev(p, t.id, 7.5, "Bonne gestion").status_code == 201
    assert float(p.get(f"/users/{t.id}/evaluations").json()["current_score"]) == 7.5
    assert ev(p, p.id, 10, "Je me note moi-même").status_code == 403


@pytest.mark.parametrize("score,comment,code", [(10.5, "x", 422), (-1, "x", 422), (7, "", 422), (7, "   ", 422)])
def test_validation(make_actor, score, comment, code):
    p = make_actor("president")
    m = seed_user("member", cell_id=1)
    assert ev(p, m.id, score, comment).status_code == code


def test_boundaries_and_inactive_and_unknown_target(make_actor):
    p = make_actor("president")
    m = seed_user("member", cell_id=1)
    assert ev(p, m.id, 0, "Zéro").status_code == 201 and ev(p, m.id, 10, "Dix").status_code == 201
    gone = seed_user("member", cell_id=1, status="inactive")
    assert ev(p, gone.id, 5, "x").status_code == 409
    import uuid
    assert ev(p, uuid.uuid4(), 5, "x").status_code == 404


def test_evaluations_cannot_be_edited_or_deleted_through_api(make_actor):
    p = make_actor("president")
    m = seed_user("member", cell_id=1)
    ev(p, m.id, 7)
    for method in ("put", "patch", "delete"):
        assert getattr(p.c, method)(f"/api/evaluations", headers=p.h).status_code == 405


def test_evaluation_is_audited_with_old_and_new_score(make_actor, owner):
    p = make_actor("president")
    m = seed_user("member", cell_id=1)
    ev(p, m.id, 3, "Absences répétées")
    row = audit_rows(owner, action="evaluation.create")[-1]
    assert row[1] == p.id and row[4] == m.id and row[5] == {"score": "5.0"} and row[6]["score"] == "3.0" and row[7] == "Absences répétées"


def test_concurrent_evaluations_keep_a_consistent_chain(make_actor, owner):
    p = make_actor("president")
    m = seed_user("member", cell_id=1)
    clients = [login(p.email) for _ in range(6)]       # one HTTP client per thread (TestClient is not thread-safe)
    with ThreadPoolExecutor(6) as ex:
        res = list(ex.map(lambda i: ev(clients[i], m.id, i + 1, f"c{i}").status_code, range(6)))
    assert res == [201] * 6
    rows = owner.execute("SELECT previous_score, new_score FROM evaluations WHERE member_id=%s ORDER BY seq", (m.id,)).fetchall()
    assert rows[0][0] == 5 and all(rows[i][0] == rows[i - 1][1] for i in range(1, len(rows)))


def test_rh_list_excludes_bureau_evaluations(make_actor):
    p, rh = make_actor("president"), make_actor("rh_manager")
    m, t = seed_user("member", cell_id=1), seed_user("treasurer")
    ev(p, m.id, 6); ev(p, t.id, 9)
    assert rh.get("/evaluations").json()["total"] == 1
    assert p.get("/evaluations").json()["total"] == 2
    assert login(t.email).get("/evaluations").status_code == 403


# ───────── observations & decisions ─────────
def test_cell_responsible_observes_own_cell_only_without_changing_scores(make_actor, owner):
    resp = make_actor("coding_responsible", cell_id=1)
    mine, other = seed_user("member", cell_id=1), seed_user("member", cell_id=2)
    assert resp.post(f"/users/{mine.id}/observations", {"body": "Très investi sur le projet"}).status_code == 201
    assert resp.post(f"/users/{other.id}/observations", {"body": "Pas de ma cellule"}).status_code == 403
    assert resp.get(f"/users/{mine.id}/observations").json()[0]["body"].startswith("Très investi")
    assert owner.execute("SELECT count(*) FROM evaluations").fetchone()[0] == 0     # scores untouched
    rh = make_actor("rh_manager")
    assert rh.get(f"/users/{mine.id}/observations").json()[0]["author_role"] == "coding_responsible"
    me = login(mine.email)
    assert me.get(f"/users/{mine.id}/observations").status_code == 404               # observations are internal


def test_decisions_are_president_only(make_actor):
    p, rh = make_actor("president"), make_actor("rh_manager")
    m = seed_user("member", cell_id=1)
    body = {"member_id": str(m.id), "decision_type": "Avertissement", "reason": "Absences non justifiées"}
    assert rh.post("/decisions", body).status_code == 403 and rh.get("/decisions").status_code == 403
    assert p.post("/decisions", body).status_code == 201
    assert p.get("/decisions").json()[0]["decision_type"] == "Avertissement"
    assert p.c.delete("/api/decisions", headers=p.h).status_code == 405
