"""Server-side RBAC: the single source of truth for who may do what.

Two layers:
  1. Capability matrix  (ROLE_PERMISSIONS)  - "may this role use this feature at all?"
  2. Object rules       (can_* functions)   - "may THIS actor act on THAT target?"  (prevents IDOR / privilege escalation)
Every endpoint must pass through both where a target object exists.
"""
from enum import StrEnum
from typing import Protocol


class RoleCode(StrEnum):
    PRESIDENT = "president"
    RH_MANAGER = "rh_manager"
    VICE_PRESIDENT = "vice_president"
    TREASURER = "treasurer"
    SUPERVISOR = "supervisor"
    CODING_RESPONSIBLE = "coding_responsible"
    COMM_EVENT_RESPONSIBLE = "comm_event_responsible"
    MEDIA_RESPONSIBLE = "media_responsible"
    MEMBER = "member"


CELL_RESPONSIBLE_ROLES = frozenset(
    {RoleCode.CODING_RESPONSIBLE, RoleCode.COMM_EVENT_RESPONSIBLE, RoleCode.MEDIA_RESPONSIBLE}
)
BUREAU_ROLES = frozenset(r for r in RoleCode if r is not RoleCode.MEMBER)
# Bureau roles other than the two administrators
OTHER_BUREAU_ROLES = BUREAU_ROLES - {RoleCode.PRESIDENT, RoleCode.RH_MANAGER}

ROLE_CELL = {  # a cell responsible is bound to exactly one cell (ids from migration 0001)
    RoleCode.CODING_RESPONSIBLE: 1,
    RoleCode.COMM_EVENT_RESPONSIBLE: 2,
    RoleCode.MEDIA_RESPONSIBLE: 3,
}


class Perm(StrEnum):
    # accounts
    USERS_LIST_MEMBERS = "users:list_members"
    USERS_LIST_BUREAU = "users:list_bureau"
    USERS_CREATE_MEMBER = "users:create_member"
    USERS_CREATE_BUREAU = "users:create_bureau"
    USERS_UPDATE_MEMBER = "users:update_member"
    USERS_UPDATE_BUREAU = "users:update_bureau"
    USERS_DEACTIVATE_MEMBER = "users:deactivate_member"
    USERS_DEACTIVATE_BUREAU = "users:deactivate_bureau"
    USERS_CHANGE_ROLE = "users:change_role"
    USERS_ASSIGN_CELL_MEMBER = "users:assign_cell_member"
    # evaluations
    EVAL_CREATE_MEMBER = "evaluations:create_member"
    EVAL_CREATE_BUREAU = "evaluations:create_bureau"
    EVAL_READ_MEMBERS = "evaluations:read_members"
    EVAL_READ_BUREAU = "evaluations:read_bureau"
    # audit / reports
    AUDIT_READ = "audit:read"
    AUDIT_VERIFY = "audit:verify"
    REPORTS_HR = "reports:hr"
    REPORTS_ALL = "reports:all"
    DECISIONS_MANAGE = "decisions:manage"
    # tasks / cells / observations
    TASKS_CREATE_ANY = "tasks:create_any"
    TASKS_CREATE_CELL = "tasks:create_cell"
    TASKS_READ_ALL = "tasks:read_all"
    CELLS_VIEW_ALL = "cells:view_all"
    OBS_CREATE_CELL = "observations:create_cell"
    OBS_READ_MEMBERS = "observations:read_members"
    # own data (every authenticated user)
    SELF_READ = "self:read"
    SELF_UPDATE = "self:update"


_SELF = {Perm.SELF_READ, Perm.SELF_UPDATE}

ROLE_PERMISSIONS: dict[RoleCode, frozenset[Perm]] = {
    RoleCode.PRESIDENT: frozenset(Perm),  # super admin
    RoleCode.RH_MANAGER: frozenset(
        _SELF
        | {
            Perm.USERS_LIST_MEMBERS,
            Perm.USERS_CREATE_MEMBER,
            Perm.USERS_UPDATE_MEMBER,
            Perm.USERS_DEACTIVATE_MEMBER,
            Perm.USERS_ASSIGN_CELL_MEMBER,
            Perm.EVAL_CREATE_MEMBER,
            Perm.EVAL_READ_MEMBERS,
            Perm.AUDIT_READ,
            Perm.REPORTS_HR,
            Perm.TASKS_CREATE_ANY,
            Perm.TASKS_READ_ALL,
            Perm.CELLS_VIEW_ALL,
            Perm.OBS_READ_MEMBERS,
        }
    ),
    RoleCode.VICE_PRESIDENT: frozenset(_SELF | {Perm.TASKS_READ_ALL, Perm.CELLS_VIEW_ALL}),
    RoleCode.SUPERVISOR: frozenset(_SELF | {Perm.TASKS_READ_ALL, Perm.CELLS_VIEW_ALL}),
    RoleCode.TREASURER: frozenset(_SELF),
    **{r: frozenset(_SELF | {Perm.TASKS_CREATE_CELL, Perm.OBS_CREATE_CELL}) for r in CELL_RESPONSIBLE_ROLES},
    RoleCode.MEMBER: frozenset(_SELF),
}


class _HasRole(Protocol):
    id: object
    role_code: str


def has_perm(role: str, perm: Perm) -> bool:
    try:
        return perm in ROLE_PERMISSIONS[RoleCode(role)]
    except (KeyError, ValueError):
        return False


def is_bureau_role(role: str) -> bool:
    return role in BUREAU_ROLES


# ───────────────────────── object-level rules ─────────────────────────
def can_create_account(actor_role: str, target_role: str) -> bool:
    """President: any role except a second President. RH Manager: ordinary members only. Others: never."""
    if target_role == RoleCode.PRESIDENT:
        return False  # single President; transfer of presidency is a deliberate out-of-band operation
    if is_bureau_role(target_role):
        return has_perm(actor_role, Perm.USERS_CREATE_BUREAU)
    return has_perm(actor_role, Perm.USERS_CREATE_MEMBER)


def can_view_user(actor: _HasRole, target: _HasRole) -> bool:
    if actor.id == target.id:
        return True
    if is_bureau_role(target.role_code):
        return has_perm(actor.role_code, Perm.USERS_LIST_BUREAU)
    return has_perm(actor.role_code, Perm.USERS_LIST_MEMBERS)


def can_update_account(actor: _HasRole, target: _HasRole) -> bool:
    """Profile fields / cell of someone ELSE (self-service is a separate, narrower endpoint)."""
    if actor.id == target.id:
        return False
    perm = Perm.USERS_UPDATE_BUREAU if is_bureau_role(target.role_code) else Perm.USERS_UPDATE_MEMBER
    return has_perm(actor.role_code, perm)


def can_deactivate_account(actor: _HasRole, target: _HasRole) -> bool:
    if actor.id == target.id or target.role_code == RoleCode.PRESIDENT:
        return False  # nobody (not even the President) can lock the President out through the app
    perm = Perm.USERS_DEACTIVATE_BUREAU if is_bureau_role(target.role_code) else Perm.USERS_DEACTIVATE_MEMBER
    return has_perm(actor.role_code, perm)


def can_change_role(actor: _HasRole, target: _HasRole, new_role: str) -> bool:
    if not has_perm(actor.role_code, Perm.USERS_CHANGE_ROLE):
        return False
    if target.role_code == RoleCode.PRESIDENT or new_role == RoleCode.PRESIDENT:
        return False
    return actor.id != target.id


def can_evaluate(actor: _HasRole, target: _HasRole) -> bool:
    """President -> anyone but self. RH Manager -> ordinary members only. Cell responsibles never (observations only)."""
    if actor.id == target.id:
        return False
    perm = Perm.EVAL_CREATE_BUREAU if is_bureau_role(target.role_code) else Perm.EVAL_CREATE_MEMBER
    return has_perm(actor.role_code, perm)


def can_read_evaluations(actor: _HasRole, target: _HasRole) -> bool:
    if actor.id == target.id:
        return True
    perm = Perm.EVAL_READ_BUREAU if is_bureau_role(target.role_code) else Perm.EVAL_READ_MEMBERS
    return has_perm(actor.role_code, perm)


# ───────────────────────── tasks, cells, observations ─────────────────────────
def _cell(o) -> int | None:
    return getattr(o, "cell_id", None)


def can_view_cell(actor, cell_id: int) -> bool:
    return has_perm(actor.role_code, Perm.CELLS_VIEW_ALL) or (_cell(actor) is not None and _cell(actor) == cell_id)


def can_create_task_in(actor, cell_id: int | None) -> bool:
    if has_perm(actor.role_code, Perm.TASKS_CREATE_ANY):
        return True
    return has_perm(actor.role_code, Perm.TASKS_CREATE_CELL) and cell_id is not None and cell_id == _cell(actor)


def can_assign_task_to(actor, assignee) -> bool:
    """President: anyone. RH Manager: ordinary members. Cell responsible: members of their own cell."""
    if actor.role_code == RoleCode.PRESIDENT:
        return True
    if actor.role_code == RoleCode.RH_MANAGER:
        return assignee.role_code == RoleCode.MEMBER
    if actor.role_code in CELL_RESPONSIBLE_ROLES:
        return assignee.role_code == RoleCode.MEMBER and _cell(assignee) == _cell(actor)
    return False


def can_manage_task(actor, task) -> bool:
    if has_perm(actor.role_code, Perm.TASKS_CREATE_ANY):
        return True
    if actor.role_code in CELL_RESPONSIBLE_ROLES and task.cell_id is not None and task.cell_id == _cell(actor):
        return True
    return task.created_by == actor.id and has_perm(actor.role_code, Perm.TASKS_CREATE_CELL)


def can_observe(actor, target) -> bool:
    """Cell responsibles file observations about members of THEIR cell (they never change scores)."""
    if actor.role_code == RoleCode.PRESIDENT:
        return actor.id != target.id
    return (has_perm(actor.role_code, Perm.OBS_CREATE_CELL) and target.role_code == RoleCode.MEMBER
            and _cell(target) is not None and _cell(target) == _cell(actor))


def can_read_observations(actor, target) -> bool:
    if actor.role_code == RoleCode.PRESIDENT:
        return True
    if actor.role_code == RoleCode.RH_MANAGER:
        return target.role_code == RoleCode.MEMBER
    return can_observe(actor, target)
