"""initial schema: accounts, sessions, evaluations, tasks, notifications, append-only audit log

Revision ID: 0001
Revises:
"""
from pathlib import Path

from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

SQL = Path(__file__).resolve().parent.parent / "sql" / "0001_initial.sql"


def upgrade() -> None:
    # The DDL lives in one reviewed SQL file (also published as database/schema.sql) because triggers,
    # grants and partial indexes are clearer as SQL than as op.* calls.
    # Raw driver connection: simple-query protocol, so '%' in RAISE messages is not parsed as a placeholder.
    # Still runs inside Alembic's transaction.
    op.get_bind().connection.driver_connection.execute(SQL.read_text(encoding="utf-8"))


def downgrade() -> None:
    # Deliberately refused: downgrading would destroy audit and evaluation history.
    raise RuntimeError("Irreversible migration: audit/evaluation history must never be dropped by a downgrade.")
