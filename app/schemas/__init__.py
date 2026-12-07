import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.permissions.rbac import RoleCode


class CellOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    code: str
    name: str


class RoleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    code: str
    label_fr: str
    is_bureau: bool


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    full_name: str
    email: str
    role_code: str
    role_label: str
    is_bureau: bool
    cell: CellOut | None
    status: str
    current_score: Decimal | None = None  # None when the viewer is not allowed to see scores
    must_change_password: bool
    created_at: datetime
    last_login_at: datetime | None


class Page(BaseModel):
    items: list[Any]
    total: int
    page: int
    page_size: int


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class SessionOut(BaseModel):
    user: UserOut
    csrf_token: str


class UserCreate(BaseModel):
    full_name: str = Field(min_length=2, max_length=150)
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)  # policy enforced in the service
    role_code: RoleCode = RoleCode.MEMBER
    cell_id: int | None = None

    @field_validator("full_name")
    @classmethod
    def _strip(cls, v: str) -> str:
        return " ".join(v.split())


class UserUpdate(BaseModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=150)
    email: EmailStr | None = None
    cell_id: int | None = None
    reason: str | None = Field(default=None, max_length=1000)


class RoleChange(BaseModel):
    role_code: RoleCode
    cell_id: int | None = None
    reason: str = Field(min_length=3, max_length=1000)


class StatusChange(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)


class ProfileUpdate(BaseModel):
    full_name: str = Field(min_length=2, max_length=150)


class ChangePassword(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


class ForgotPassword(BaseModel):
    email: EmailStr


class ResetPassword(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    new_password: str = Field(min_length=1, max_length=256)


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    seq: int
    actor_id: uuid.UUID | None
    actor_role: str | None
    action: str
    target_type: str | None
    target_id: uuid.UUID | None
    old_values: dict | None
    new_values: dict | None
    reason: str | None
    ip_address: str | None
    request_id: str | None
    created_at: datetime
    row_hash: str
