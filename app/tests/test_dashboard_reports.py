import pytest

from app.tests.conftest import audit_rows, login, seed_user


def ev(a, mid, score, comment="ok"):
    return a.post("/evaluations", {"member_id": str(mid), "new_score": score, "comment": comment})


@pytest.fixture
def club(make_actor):
    p, rh = make_actor("president"), make_actor("rh_manager")
    ms = [seed_user("member", cell_id=c, name=f"Membre {i}", email=f"m{i}@clubrh.org") for i, c in enumerate([1, 1, 2, 3])]
    ev(p, ms[0].id, 9); ev(p, ms[1].id, 3); ev(rh, ms[2].id, 7)
    seed_user("treasurer"); 
    return p, rh, ms


def test_president_dashboard(club):
    p, _, _ = club
    d = p.get("/dashboard").json()
    assert d["kind"] == "president"
    t = d["stats"]["totals"]
    assert t["members"] == 4 and t["active"] >= 4 and t["bureau"] >= 3
    assert [c["members"] for c in d["stats"]["cells"]] == [2, 1, 1]
    assert d["stats"]["distribution"]["8–10"] == 1 and len(d["recent_evaluations"]) == 3
    assert [f["score"] for f in d["follow_up"]] == [3.0] and d["recent_actions"]


def test_rh_dashboard_has_no_bureau_data(club):
    _, rh, _ = club
    d = rh.get("/dashboard").json()
    assert d["kind"] == "rh" and d["stats"]["totals"]["bureau"] == 0 and "recent_actions" not in d


def test_member_and_bureau_dashboards_are_personal_only(club, make_actor):
    _, _, ms = club
    d = login(ms[0].email).get("/dashboard").json()
    assert d["kind"] == "member" and float(d["history"]["current_score"]) == 9 and "stats" not in d and "follow_up" not in d
    t = make_actor("treasurer", email="t2@clubrh.org") if False else None
    resp = make_actor("coding_responsible", cell_id=1)
    r = resp.get("/dashboard").json()
    assert r["kind"] == "bureau" and r["cell"]["cell"]["id"] == 1 and "stats" not in r


def test_cell_overview_visibility(club, make_actor):
    p, rh, ms = club
    # RH sees scores; own-cell member sees names only; other cell -> 404; VP sees everything but no scores
    assert any(m["score"] == 9.0 for m in rh.get("/cells/1/overview").json()["members"])
    me = login(ms[0].email)
    ov = me.get("/cells/1/overview").json()
    assert all(m["score"] is None and m["email"] is None for m in ov["members"]) and ov["stats"]["members"] == 2
    assert me.get("/cells/2/overview").status_code == 404
    vp = make_actor("vice_president")
    assert vp.get("/cells/2/overview").status_code == 200
    resp = make_actor("coding_responsible", cell_id=1)
    r = resp.get("/cells/1/overview").json()
    assert all(m["score"] is None for m in r["members"]) and any(m["email"] for m in r["members"])


def test_reports_access_and_scope(club, make_actor):
    p, rh, ms = club
    assert p.get("/reports/overview").json()["totals"]["bureau"] >= 3
    r = rh.get("/reports/overview").json()
    assert r["totals"]["bureau"] == 0 and r["totals"]["total"] == 4 and r["top"][0]["score"] == 9.0 and r["bottom"][0]["score"] == 3.0
    assert {c["category"] for c in r["evaluations_by_category"]} == {"Sans catégorie"}
    assert len(r["evaluation_trend"]) == 1 and r["evaluation_trend"][0]["n"] == 3
    assert rh.get("/reports/overview?cell_id=1").json()["totals"]["total"] == 2
    for who in (login(ms[0].email), make_actor("vice_president"), make_actor("supervisor")):
        assert who.get("/reports/overview").status_code == 403
        assert who.get("/reports/export/members.csv").status_code == 403


def test_csv_export_scope_audit_and_formula_injection(club, owner):
    p, rh, ms = club
    owner.execute("UPDATE users SET full_name='=HYPERLINK(\"http://evil\")' WHERE id=%s", (ms[3].id,)) if False else None
    csv = rh.get("/reports/export/members.csv")
    assert csv.status_code == 200 and csv.headers["content-type"].startswith("text/csv") and "attachment" in csv.headers["content-disposition"]
    assert "Membre 0" in csv.text and "Test treasurer" not in csv.text          # RH export never includes Bureau
    assert "Test treasurer" in p.get("/reports/export/members.csv").text
    assert "Très" not in rh.get("/reports/export/evaluations.csv").text and "Membre 0" in rh.get("/reports/export/evaluations.csv").text
    assert rh.get("/reports/export/nothing.csv").status_code == 404
    assert audit_rows(owner, action="report.export")


def test_csv_neutralises_formulas(make_actor, owner):
    p = make_actor("president")
    seed_user("member", cell_id=1, name="=cmd|' /C calc'!A0", email="evil@clubrh.org")
    assert "'=cmd" in p.get("/reports/export/members.csv").text


def test_notifications_read_and_idor(make_actor):
    p = make_actor("president")
    a, b = seed_user("member", cell_id=1, email="na@clubrh.org"), seed_user("member", cell_id=1, email="nb@clubrh.org")
    ev(p, a.id, 8)
    na, nb = login("na@clubrh.org"), login("nb@clubrh.org")
    items = na.get("/notifications").json()
    assert items["unread"] == 1
    nid = items["items"][0]["id"]
    assert nb.post(f"/notifications/{nid}/read").status_code == 404            # cannot touch someone else's
    assert na.post(f"/notifications/{nid}/read").status_code == 204
    assert na.get("/notifications").json()["unread"] == 0
    ev(p, a.id, 4)
    assert na.post("/notifications/read-all").status_code == 204 and na.get("/notifications?unread_only=true").json()["items"] == []
