"""Settings, read from environment variables or from a .env file."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit

from pydantic import SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

LOCAL_HOSTS = {"localhost", "127.0.0.1"}


def site_address(url: str) -> str:
    """Check the address of a site and bring it into the form that links are built from."""
    parts = urlsplit(url)
    if parts.hostname in LOCAL_HOSTS and parts.scheme == "http":
        example = "http://localhost:8000"
    else:
        example = "https://example.com"
    if not parts.hostname or parts.scheme != example.partition(":")[0] or parts.path.strip("/"):
        raise ValueError(f"The address of the site must look like {example}")
    return f"{parts.scheme}://{parts.netloc}"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # The default is a file in the current folder. In production, use PostgreSQL.
    database_url: str = "sqlite:///securereview.db"

    # If empty, the web server runs the scans itself. If set, it hands them to Celery workers.
    redis_url: str = ""

    # The address of this site. Links and the login use it.
    public_url: str = "http://localhost:8000"

    # The host names this site answers to, separated by commas. The one in PUBLIC_URL is included.
    allowed_hosts: Annotated[list[str], NoDecode] = ["localhost", "127.0.0.1"]

    # The GitHub App, for the login and for pull requests. `securereview-web setup-github`
    # creates one. Without it there is no login, and the site only works on this computer.
    github_app_slug: str = ""
    github_client_id: str = ""
    github_client_secret: SecretStr = SecretStr("")
    github_private_key: SecretStr = SecretStr("")
    github_webhook_secret: SecretStr = SecretStr("")

    # Behind a proxy, the header in which it passes on the address of the visitor. It must be one
    # that visitors cannot set themselves. Scans without a login are limited per address.
    client_ip_header: str = ""

    max_upload_mb: int = 20
    frontend_dir: Path = Path(__file__).parents[2] / "frontend" / "dist"

    @field_validator("allowed_hosts", mode="before")
    @classmethod
    def _split_hosts(cls, value: object) -> object:
        if isinstance(value, str):
            return [host.strip() for host in value.split(",") if host.strip()]
        return value

    @field_validator("public_url")
    @classmethod
    def _check_address(cls, url: str) -> str:
        return site_address(url)

    @field_validator("github_private_key")
    @classmethod
    def _restore_line_breaks(cls, key: SecretStr) -> SecretStr:
        """Many hosting services only accept one line, so the key may be written with \\n."""
        return SecretStr(key.get_secret_value().replace("\\n", "\n"))

    @model_validator(mode="after")
    def _check_github(self) -> Settings:
        host = urlsplit(self.public_url).hostname
        if host not in self.allowed_hosts and "*" not in self.allowed_hosts:
            self.allowed_hosts = [*self.allowed_hosts, host]

        names = [name for name in type(self).model_fields if name.startswith("github_")]
        missing = [name.upper() for name in names if not _text(getattr(self, name))]
        if 0 < len(missing) < len(names):
            raise ValueError(f"These settings are missing: {', '.join(missing)}")
        if missing and host not in LOCAL_HOSTS:
            raise ValueError(
                f"{host} needs the GITHUB_ settings. Without them there is no login, "
                "and every visitor could read and delete all scans"
            )
        return self

    @property
    def github_enabled(self) -> bool:
        return bool(self.github_client_id)

    @property
    def is_https(self) -> bool:
        return self.public_url.startswith("https://")

    @field_validator("database_url")
    @classmethod
    def _use_psycopg(cls, url: str) -> str:
        """Hosting services hand out postgres:// links. SQLAlchemy also needs the driver name."""
        scheme, separator, rest = url.partition("://")
        if scheme in {"postgres", "postgresql"}:
            scheme = "postgresql+psycopg"
        return scheme + separator + rest


def explain(problem: Mapping[str, Any]) -> str:
    """One sentence about a value that Pydantic refused."""
    if problem["type"] == "value_error":  # raised by our own checks, so already a full sentence
        return str(problem["ctx"]["error"])
    return f"{problem['loc'][-1]}: {problem['msg']}"


def _text(value: str | SecretStr) -> str:
    return value.get_secret_value() if isinstance(value, SecretStr) else value
