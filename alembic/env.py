from alembic import context
from sqlalchemy import create_engine

from app.core.config import get_settings

# Migrations run as the OWNER role; the application itself never has DDL rights.
url = get_settings().migration_database_url


def run_migrations() -> None:
    engine = create_engine(url)
    with engine.connect() as conn:
        context.configure(connection=conn, target_metadata=None)
        with context.begin_transaction():
            context.run_migrations()


run_migrations()
