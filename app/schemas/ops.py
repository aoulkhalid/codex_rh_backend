import uuid
from datetime import datetime
from decimal import Decimal

from pydantic import BaseModel, Field


class EvaluationIn(BaseModel):
    member_id: uuid.UUID
    new_score: Decimal = Field(ge=0, le=10, max_digits=4, decimal_places=2)
    comment: str = Field(min_length=1, max_length=2000)
    category_id: int | None = Field(default=None, ge=1, le=7)
    task_id: uuid.UUID | None = None


class ObservationIn(BaseModel):
    body: str = Field(min_length=3, max_length=2000)


class DecisionIn(BaseModel):
    member_id: uuid.UUID
    decision_type: str = Field(min_length=2, max_length=100)
    reason: str = Field(min_length=3, max_length=2000)


class TaskIn(BaseModel):
    title: str = Field(min_length=2, max_length=200)
    description: str = Field(default="", max_length=5000)
    priority: str = "medium"
    deadline: datetime | None = None
    cell_id: int | None = None
    assignee_ids: list[uuid.UUID] = []
    include_cell_members: bool = True


class TaskUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=2, max_length=200)
    description: str | None = Field(default=None, max_length=5000)
    priority: str | None = None
    deadline: datetime | None = None


class TaskStatusIn(BaseModel):
    status: str
    report: str | None = Field(default=None, max_length=5000)


class AssignIn(BaseModel):
    user_ids: list[uuid.UUID] = Field(min_length=1, max_length=100)


class CommentIn(BaseModel):
    body: str = Field(min_length=1, max_length=2000)
