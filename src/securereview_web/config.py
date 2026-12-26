"""Settings, read from environment variables or from a .env file."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

from pydantic import field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # The default is a file in the current folder. In production, use PostgreSQL.
    database_url: str = "sqlite:///securereview.db"

    # If empty, the web server runs the scans itself. If set, it hands them to Celery workers.
    redis_url: str = ""

    # The names this site is reached by, separated by commas. Requests for others are refused.
    allowed_hosts: Annotated[list[str], NoDecode] = ["localhost", "127.0.0.1"]

    max_upload_mb: int = 20
    frontend_dir: Path = Path(__file__).parents[2] / "frontend" / "dist"

    @field_validator("allowed_hosts", mode="before")
    @classmethod
    def _split_hosts(cls, value: object) -> object:
        if isinstance(value, str):
            return [host.strip() for host in value.split(",") if host.strip()]
        return value

    @field_validator("database_url")
    @classmethod
    def _use_psycopg(cls, url: str) -> str:
        """Hosting services hand out postgres:// links. SQLAlchemy also needs the driver name."""
        scheme, separator, rest = url.partition("://")
        if scheme in {"postgres", "postgresql"}:
            scheme = "postgresql+psycopg"
        return scheme + separator + rest
