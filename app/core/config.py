from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Runtime connection: uses the LEAST-PRIVILEGE role (no UPDATE/DELETE on audit_logs/evaluations).
    database_url: str = "postgresql+psycopg://clubrh_app:app_pw@localhost:5432/clubrh"
    # Migration connection: owner role, used only by Alembic.
    migration_database_url: str = "postgresql+psycopg://clubrh_owner:owner_pw@localhost:5432/clubrh"

    environment: str = "development"  # development | production | test
    session_cookie_name: str = "clubrh_session"
    session_ttl_hours: int = 12
    cookie_secure: bool = True
    cookie_samesite: str = "lax"
    cors_origins: list[str] = ["http://localhost:3000", "http://127.0.0.1:3000"]

    password_min_length: int = 10
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    reset_token_ttl_minutes: int = 30
    rate_limit_login_per_minute: int = 10
    # Dev only: log the reset link to the console since no SMTP is wired yet.
    log_reset_links: bool = False


@lru_cache
def get_settings() -> Settings:
    return Settings()
