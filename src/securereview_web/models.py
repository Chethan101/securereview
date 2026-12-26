"""The database tables."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID, uuid4

from sqlalchemy import JSON, BigInteger, ForeignKey, LargeBinary, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base, UtcDateTime

NAME_LENGTH = 200


def now() -> datetime:
    return datetime.now(UTC)


class Status(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


class Source(StrEnum):
    PASTE = "paste"
    UPLOAD = "upload"
    GITHUB = "github"
    PULL_REQUEST = "pull_request"


LOCAL_USER_ID = 0


class User(Base):
    """A GitHub account. The id is GitHub's own, because an account can change its name.

    Without GitHub login there is a single user with the id 0, who owns everything.
    """

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    login: Mapped[str] = mapped_column(String(100))
    avatar_url: Mapped[str] = mapped_column(String(500), default="")
    is_organization: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=now)


class Login(Base):
    """A signed-in browser. The table only has a hash, so reading it does not give access."""

    __tablename__ = "logins"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime] = mapped_column(UtcDateTime)


class Project(Base):
    """Groups the scans of one code base, so that they can be compared over time."""

    __tablename__ = "projects"
    __table_args__ = (UniqueConstraint("owner_id", "name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(NAME_LENGTH))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=now)


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    source: Mapped[str] = mapped_column(String(20))
    # A file name, owner/repository or owner/repository#pull-request.
    label: Mapped[str] = mapped_column(String(NAME_LENGTH))
    status: Mapped[str] = mapped_column(String(20), default=Status.QUEUED, index=True)
    error: Mapped[str | None] = mapped_column(Text)

    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=now, index=True)
    started_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UtcDateTime)

    files_scanned: Mapped[int] = mapped_column(default=0)
    lines_scanned: Mapped[int] = mapped_column(default=0)
    high: Mapped[int] = mapped_column(default=0)
    medium: Mapped[int] = mapped_column(default=0)
    low: Mapped[int] = mapped_column(default=0)
    test_findings: Mapped[int] = mapped_column(default=0)  # in test code, not counted above

    # Files that were not scanned, or not completely. Only the first few are kept.
    file_error_count: Mapped[int] = mapped_column(default=0)
    file_errors: Mapped[list[dict[str, str]]] = mapped_column(JSON, default=list)

    # Only for pull requests.
    installation_id: Mapped[int | None] = mapped_column(BigInteger)  # gives access to GitHub
    pull_number: Mapped[int | None]
    commit: Mapped[str | None] = mapped_column(String(64))

    project: Mapped[Project] = relationship(lazy="joined")
    findings: Mapped[list[Finding]] = relationship(order_by="Finding.id", passive_deletes=True)


class Upload(Base):
    """Submitted code that is waiting to be scanned. Deleted as soon as the scan is finished."""

    __tablename__ = "uploads"

    scan_id: Mapped[UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True
    )
    content: Mapped[bytes] = mapped_column(LargeBinary)


class Finding(Base):
    """One problem. Sorting by id gives the most severe first, and those in test code last."""

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    rule_id: Mapped[str] = mapped_column(String(20))
    title: Mapped[str] = mapped_column(String(100))
    severity: Mapped[str] = mapped_column(String(10))
    confidence: Mapped[str] = mapped_column(String(10))
    owasp: Mapped[str] = mapped_column(String(100))
    cwe: Mapped[str] = mapped_column(String(20))
    path: Mapped[str] = mapped_column(Text)
    line: Mapped[int]
    column: Mapped[int]
    end_line: Mapped[int]
    snippet: Mapped[str] = mapped_column(Text)
    message: Mapped[str] = mapped_column(Text)
    recommendation: Mapped[str] = mapped_column(Text)
    example_fix: Mapped[str] = mapped_column(Text)
    related_line: Mapped[int | None]
    in_test_code: Mapped[bool] = mapped_column(default=False)
