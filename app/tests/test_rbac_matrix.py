"""The permission matrix, asserted exhaustively. Mirrors docs/permissions.md and the UML use-case diagram."""
import uuid
from types import SimpleNamespace as U

import pytest

from app.permissions import rbac
from app.permissions.rbac import Perm, RoleCode

R = [r.value for r in RoleCode]
BUREAU_OTHER = ["vice_president", "treasurer", "supervisor", "coding_responsible", "comm_event_responsible", "media_responsible"]


def u(role): return U(id=uuid.uuid4(), role_code=role)


@pytest.mark.parametrize("actor,target,allowed", [
    ("president", "member", True), ("president", "vice_president", True), ("president", "rh_manager", True),
    ("president", "president", False),  # single president
    ("rh_manager", "member", True),
    *[("rh_manager", b, False) for b in BUREAU_OTHER + ["rh_manager", "president"]],
    *[(a, t, False) for a in BUREAU_OTHER + ["member"] for t in R],
])
def test_create_account(actor, target, allowed):
    assert rbac.can_create_account(actor, target) is allowed


@pytest.mark.parametrize("actor,target,allowed", [
    ("president", "member", True), ("president", "treasurer", True), ("president", "rh_manager", True),
    ("rh_manager", "member", True), ("rh_manager", "treasurer", False), ("rh_manager", "president", False),
    *[(a, "member", False) for a in BUREAU_OTHER + ["member"]],
])
def test_evaluate(actor, target, allowed):
    assert rbac.can_evaluate(u(actor), u(target)) is allowed


def test_nobody_evaluates_themselves():
    for r in R:
        me = u(r)
        assert not rbac.can_evaluate(me, me)


def test_only_president_changes_roles_or_bureau():
    for r in R:
        for t in R:
            a, tgt = u(r), u(t)
            expect_role = r == "president" and t != "president"
            assert rbac.can_change_role(a, tgt, "treasurer") is expect_role
            if r != "president":
                assert not rbac.can_update_account(a, u("treasurer")) and not rbac.can_deactivate_account(a, u("treasurer"))


def test_rh_manager_scope_is_members_only():
    rh = u("rh_manager")
    for b in BUREAU_OTHER + ["president", "rh_manager"]:
        t = u(b)
        assert not rbac.can_update_account(rh, t)
        assert not rbac.can_deactivate_account(rh, t)
        assert not rbac.can_view_user(rh, t)
        assert not rbac.can_read_evaluations(rh, t)
    m = u("member")
    assert rbac.can_update_account(rh, m) and rbac.can_deactivate_account(rh, m) and rbac.can_view_user(rh, m)


def test_president_cannot_be_deactivated_and_nobody_self_deactivates():
    pres = u("president")
    assert not rbac.can_deactivate_account(u("president"), pres)
    me = u("member")
    assert not rbac.can_deactivate_account(me, me)


@pytest.mark.parametrize("role", ["treasurer", "member"])
def test_regular_roles_have_only_self_permissions(role):
    assert rbac.ROLE_PERMISSIONS[RoleCode(role)] == {Perm.SELF_READ, Perm.SELF_UPDATE}


@pytest.mark.parametrize("role", ["vice_president", "supervisor"])
def test_vp_and_supervisor_are_read_only_on_tasks_and_cells(role):
    assert rbac.ROLE_PERMISSIONS[RoleCode(role)] == {Perm.SELF_READ, Perm.SELF_UPDATE, Perm.TASKS_READ_ALL, Perm.CELLS_VIEW_ALL}


@pytest.mark.parametrize("role", ["coding_responsible", "comm_event_responsible", "media_responsible"])
def test_cell_responsibles_observe_and_create_cell_tasks_but_never_evaluate(role):
    p = rbac.ROLE_PERMISSIONS[RoleCode(role)]
    assert Perm.OBS_CREATE_CELL in p and Perm.TASKS_CREATE_CELL in p
    assert Perm.EVAL_CREATE_MEMBER not in p and Perm.EVAL_CREATE_BUREAU not in p


def test_observation_and_task_object_rules():
    C = lambda role, cell=None: U(id=uuid.uuid4(), role_code=role, cell_id=cell)
    resp, mine, other = C("coding_responsible", 1), C("member", 1), C("member", 2)
    assert rbac.can_observe(resp, mine) and not rbac.can_observe(resp, other)
    assert not rbac.can_observe(C("treasurer"), mine) and not rbac.can_observe(C("member", 1), mine)
    assert rbac.can_read_observations(C("rh_manager"), mine) and not rbac.can_read_observations(C("rh_manager"), C("treasurer"))
    assert rbac.can_assign_task_to(resp, mine) and not rbac.can_assign_task_to(resp, other)
    assert rbac.can_assign_task_to(C("rh_manager"), other) and not rbac.can_assign_task_to(C("rh_manager"), C("treasurer"))
    assert rbac.can_assign_task_to(C("president"), C("treasurer"))
    assert rbac.can_create_task_in(resp, 1) and not rbac.can_create_task_in(resp, 2) and not rbac.can_create_task_in(resp, None)
    assert not rbac.can_create_task_in(C("member", 1), 1) and not rbac.can_create_task_in(C("vice_president"), 1)
    assert rbac.can_view_cell(C("vice_president"), 3) and rbac.can_view_cell(mine, 1) and not rbac.can_view_cell(mine, 2)


def test_audit_access():
    assert rbac.has_perm("president", Perm.AUDIT_READ) and rbac.has_perm("rh_manager", Perm.AUDIT_READ)
    assert rbac.has_perm("president", Perm.AUDIT_VERIFY) and not rbac.has_perm("rh_manager", Perm.AUDIT_VERIFY)
    assert not any(rbac.has_perm(r, Perm.AUDIT_READ) for r in BUREAU_OTHER + ["member"])


def test_unknown_role_has_nothing():
    assert not rbac.has_perm("hacker", Perm.SELF_READ)


def test_members_read_only_own_evaluations():
    a, b = u("member"), u("member")
    assert rbac.can_read_evaluations(a, a) and not rbac.can_read_evaluations(a, b)
