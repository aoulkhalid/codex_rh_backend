import os

from sqlalchemy import text

from app.core.db import SessionLocal
from app.tests.conftest import login


def test_demo_seed_builds_a_valid_club(monkeypatch, owner):
    monkeypatch.setenv("DEMO_PASSWORD", "Demo-Club-2026!")
    from scripts import seed_demo
    assert seed_demo.main() == 0
    q = lambda sql: owner.execute(sql).fetchone()[0]
    assert q("SELECT count(*) FROM users WHERE role_id = 9") == 50
    assert sorted(r[0] for r in owner.execute("SELECT count(*) FROM users WHERE role_id=9 GROUP BY cell_id")) == [13, 15, 22]
    assert q("SELECT count(*) FROM users WHERE role_id <> 9") == 8                 # the whole Bureau
    assert q("SELECT count(*) FROM evaluations") > 40 and q("SELECT count(*) FROM tasks") >= 15
    assert q("SELECT verify_audit_chain() IS NULL")                                # the seed went through the audited services
    p = login("president@demo.clubrh.org", "Demo-Club-2026!")
    assert p.get("/dashboard").json()["stats"]["totals"]["members"] == 50
    assert seed_demo.main() == 1                                                   # refuses to seed twice


def test_demo_seed_refuses_production(monkeypatch):
    from app.core.config import get_settings
    from scripts import seed_demo
    monkeypatch.setenv("DEMO_PASSWORD", "Demo-Club-2026!")
    monkeypatch.setattr(get_settings(), "environment", "production")
    assert seed_demo.main() == 2
