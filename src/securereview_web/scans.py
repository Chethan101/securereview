"""Creating scans, for people who submit code and for pull requests."""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .database import insert_missing
from .jobs import Queue, QueueUnavailable, fail_scan
from .models import Project, Scan, Source, Status, Upload, User

MAX_WAITING = 10  # for each person, so that nobody can keep everyone else waiting


def check_waiting(session: Session, owner: User) -> None:
    waiting = session.scalar(
        select(func.count())
        .select_from(Scan)
        .join(Scan.project)
        .where(
            Project.owner_id == owner.id,
            Scan.source != Source.PULL_REQUEST,
            Scan.status.in_([Status.QUEUED, Status.RUNNING]),
        )
    )
    if waiting >= MAX_WAITING:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"You already have {waiting} unfinished scans. Wait until one of them is done.",
        )


def start_scan(
    session: Session,
    queue: Queue,
    owner: User,
    project: str,
    *,
    content: bytes | None = None,
    **details: Any,
) -> Scan:
    scan = Scan(project=get_project(session, owner, project), **details)
    session.add(scan)
    session.flush()
    if content is not None:
        session.add(Upload(scan_id=scan.id, content=content))
    # Committed first, so that the worker can find the scan.
    session.commit()
    try:
        queue.submit(scan.id)
    except QueueUnavailable:
        message = "The scan queue is not available. Please try again later."
        fail_scan(session, scan.id, message)
        session.commit()
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, message) from None
    return scan


def get_project(session: Session, owner: User, name: str) -> Project:
    """The owner's project with this name. Creates it if there is none."""
    insert_missing(session, Project, owner_id=owner.id, name=name)
    return session.scalars(
        select(Project).where(Project.owner_id == owner.id, Project.name == name)
    ).one()
