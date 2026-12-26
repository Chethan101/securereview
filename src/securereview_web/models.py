"""The database tables."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID, uuid4

from sqlalchemy import JSON, ForeignKey, LargeBinary, String, Text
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


class Project(Base):
    """Groups the scans of one code base, so that they can be compared over time."""

    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(NAME_LENGTH), unique=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=now)


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    source: Mapped[str] = mapped_column(String(20))
    label: Mapped[str] = mapped_column(String(NAME_LENGTH))  # a file name or owner/repository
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

    # Files that were not scanned, or not completely. Only the first few are kept.
    file_error_count: Mapped[int] = mapped_column(default=0)
    file_errors: Mapped[list[dict[str, str]]] = mapped_column(JSON, default=list)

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
    """One problem. Rows are stored most severe first, so sorting by id keeps that order."""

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
