from datetime import UTC, datetime, timedelta

from app.tests.conftest import audit_rows, login, seed_user

past = lambda h=1: (datetime.now(UTC) - timedelta(hours=h)).isoformat()
future = lambda h=72: (datetime.now(UTC) + timedelta(hours=h)).isoformat()


def new_task(a, **kw):
    return a.post("/tasks", {"title": "Atelier Next.js", "priority": "high", **kw})


def test_cell_task_auto_assigns_cell_members_and_notifies(make_actor, owner):
    rh = make_actor("rh_manager")
    m1, m2, other = seed_user("member", cell_id=1, email="m1@clubrh.org"), seed_user("member", cell_id=1), seed_user("member", cell_id=2)
    r = new_task(rh, cell_id=1, deadline=future())
    assert r.status_code == 201
    assert {a["id"] for a in r.json()["assignees"]} == {str(m1.id), str(m2.id)}
    assert login("m1@clubrh.org").get("/notifications").json()["items"][0]["title"] == "Nouvelle tâche"
    assert audit_rows(owner, action="task.create") and audit_rows(owner, action="task.assign")
    # a member of another cell can neither see nor open it
    o = login(other.email)
    assert o.get("/tasks").json()["total"] == 0 and o.get(f"/tasks/{r.json()['id']}").status_code == 404


def test_who_can_create_tasks(make_actor):
    assert new_task(make_actor("president")).status_code == 201
    resp = make_actor("coding_responsible", cell_id=1)
    assert new_task(resp, cell_id=1).status_code == 201
    assert new_task(resp, cell_id=2).status_code == 403
    assert new_task(resp).status_code == 403                       # cell responsibles must target their own cell
    for role, cell in (("vice_president", None), ("treasurer", None), ("member", 1)):
        assert new_task(make_actor(role, cell_id=cell), cell_id=cell).status_code == 403


def test_assignment_rules(make_actor):
    rh, p = make_actor("rh_manager"), make_actor("president")
    t, m = seed_user("treasurer"), seed_user("member", cell_id=3)
    assert new_task(rh, assignee_ids=[str(t.id)]).status_code == 403      # RH cannot give work to Bureau members
    assert rh.get("/tasks").json()["total"] == 0                           # ...and the half-created task was rolled back
    assert new_task(rh, assignee_ids=[str(m.id)]).status_code == 201
    assert new_task(p, assignee_ids=[str(t.id)]).status_code == 201
    resp = make_actor("coding_responsible", cell_id=1)
    assert new_task(resp, cell_id=1, assignee_ids=[str(m.id)]).status_code == 403   # member of another cell


def test_assignee_updates_status_with_report_and_audit(make_actor, owner):
    p = make_actor("president")
    m = seed_user("member", cell_id=1, email="w@clubrh.org")
    tid = new_task(p, assignee_ids=[str(m.id)]).json()["id"]
    w = login("w@clubrh.org")
    assert w.post(f"/tasks/{tid}/status", {"status": "in_progress"}).json()["status"] == "in_progress"
    r = w.post(f"/tasks/{tid}/status", {"status": "completed", "report": "Atelier livré, 25 participants"})
    assert r.json()["completion_report"].startswith("Atelier livré")
    row = audit_rows(owner, action="task.status_change")[-1]
    assert row[5]["status"] == "in_progress" and row[6]["status"] == "completed"
    assert w.post(f"/tasks/{tid}/status", {"status": "pending"}).status_code == 409      # closed: only managers reopen
    assert p.post(f"/tasks/{tid}/status", {"status": "pending"}).status_code == 200
    # creator was notified of the progress
    assert any(n["title"] == "Statut de tâche modifié" for n in p.get("/notifications").json()["items"])


def test_non_assignee_cannot_touch_task_and_member_cannot_cancel(make_actor):
    p = make_actor("president")
    a, b = seed_user("member", cell_id=1, email="a@clubrh.org"), seed_user("member", cell_id=2, email="b@clubrh.org")
    tid = new_task(p, assignee_ids=[str(a.id)]).json()["id"]
    assert login("b@clubrh.org").post(f"/tasks/{tid}/status", {"status": "completed"}).status_code == 404
    assert login("a@clubrh.org").post(f"/tasks/{tid}/status", {"status": "cancelled"}).status_code == 403
    assert login("a@clubrh.org").post(f"/tasks/{tid}/assignees", {"user_ids": [str(b.id)]}).status_code == 403
    assert login("a@clubrh.org").patch(f"/tasks/{tid}", {"title": "Hack"}).status_code == 403


def test_overdue_is_derived_and_cannot_be_set_manually(make_actor):
    p = make_actor("president")
    m = seed_user("member", cell_id=1)
    late = new_task(p, title="En retard", deadline=past(), assignee_ids=[str(m.id)]).json()
    new_task(p, title="OK", deadline=future(), assignee_ids=[str(m.id)])
    assert late["effective_status"] == "overdue" and late["status"] == "pending"
    assert [t["title"] for t in p.get("/tasks?status=overdue").json()["items"]] == ["En retard"]
    assert [t["title"] for t in p.get("/tasks?status=pending").json()["items"]] == ["OK"]
    assert p.post(f"/tasks/{late['id']}/status", {"status": "overdue"}).status_code == 422
    assert p.get("/tasks?status=bogus").status_code == 422


def test_comments_and_updates(make_actor):
    p = make_actor("president")
    m = seed_user("member", cell_id=1, email="c@clubrh.org")
    tid = new_task(p, assignee_ids=[str(m.id)]).json()["id"]
    assert login("c@clubrh.org").post(f"/tasks/{tid}/comments", {"body": "Je commence demain"}).status_code == 201
    assert p.get(f"/tasks/{tid}").json()["comments"][0]["body"] == "Je commence demain"
    assert p.patch(f"/tasks/{tid}", {"priority": "urgent"}).json()["priority"] == "urgent"
    assert p.patch(f"/tasks/{tid}", {"priority": "whenever"}).status_code == 422


def test_deadline_notifications_created_once(make_actor):
    p = make_actor("president")
    m = seed_user("member", cell_id=1, email="d@clubrh.org")
    new_task(p, title="Bientôt", deadline=future(24), assignee_ids=[str(m.id)])
    d = login("d@clubrh.org")
    first = [n for n in d.get("/notifications").json()["items"] if n["title"] == "Échéance proche"]
    again = [n for n in d.get("/notifications").json()["items"] if n["title"] == "Échéance proche"]
    assert len(first) == 1 and len(again) == 1


def test_vp_can_read_all_tasks_but_not_modify(make_actor):
    p, vp = make_actor("president"), make_actor("vice_president")
    tid = new_task(p, cell_id=2).json()["id"]
    assert vp.get("/tasks").json()["total"] == 1 and vp.get(f"/tasks/{tid}").status_code == 200
    assert vp.post(f"/tasks/{tid}/status", {"status": "cancelled"}).status_code == 403
