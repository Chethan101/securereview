"""The API endpoints."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import PurePosixPath
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, UploadFile, status
from sqlalchemy import and_, delete, func, select
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import Session, aliased, selectinload

from . import schemas
from .jobs import Queue, QueueUnavailable, fail_scan
from .models import NAME_LENGTH, Project, Scan, Source, Status, Upload

router = APIRouter(prefix="/api")


def get_session(request: Request) -> Iterator[Session]:
    with request.app.state.sessions() as session:
        yield session


def get_queue(request: Request) -> Queue:
    return request.app.state.queue


SessionDep = Annotated[Session, Depends(get_session)]
QueueDep = Annotated[Queue, Depends(get_queue)]
ACCEPTED = status.HTTP_202_ACCEPTED


@router.post("/scans", status_code=ACCEPTED, response_model=schemas.ScanOut)
def scan_code(body: schemas.CodeIn, request: Request, session: SessionDep, queue: QueueDep):
    """Scan pasted code."""
    return _start_scan(
        request,
        session,
        queue,
        project=body.project or "Pasted code",
        source=Source.PASTE,
        label=body.filename or "pasted.py",
        content=body.code.encode(),
    )


@router.post("/scans/upload", status_code=ACCEPTED, response_model=schemas.ScanOut)
def scan_upload(
    file: UploadFile,
    request: Request,
    session: SessionDep,
    queue: QueueDep,
    project: Annotated[schemas.Name, Form()] = "",
):
    """Scan a Python file, or a zip archive of a project."""
    name = PurePosixPath((file.filename or "").replace("\\", "/")).name
    name = "".join(character for character in name if character.isprintable())
    if not name.lower().endswith((".py", ".pyw", ".zip")):
        raise HTTPException(422, "Choose a .py file or a .zip file.")
    if len(name) > NAME_LENGTH:
        raise HTTPException(422, f"The file name is longer than {NAME_LENGTH} characters.")
    return _start_scan(
        request,
        session,
        queue,
        project=project or PurePosixPath(name).stem,
        source=Source.UPLOAD,
        label=name,
        content=file.file.read(),
    )


@router.post("/scans/github", status_code=ACCEPTED, response_model=schemas.ScanOut)
def scan_repository(
    body: schemas.RepositoryIn, request: Request, session: SessionDep, queue: QueueDep
):
    """Scan a public GitHub repository."""
    return _start_scan(
        request,
        session,
        queue,
        project=body.repository,
        source=Source.GITHUB,
        label=body.repository,
    )


def _start_scan(
    request: Request,
    session: Session,
    queue: Queue,
    *,
    project: str,
    source: Source,
    label: str,
    content: bytes | None = None,
) -> Scan:
    scan = Scan(project=_get_or_create_project(session, project), source=source, label=label)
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
        fail_scan(request.app.state.sessions, scan.id, message)
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, message) from None
    return scan


def _get_or_create_project(session: Session, name: str) -> Project:
    # ON CONFLICT makes this safe when two requests create the same project at once.
    dialect = {"postgresql": postgresql, "sqlite": sqlite}[session.get_bind().dialect.name]
    session.execute(dialect.insert(Project).values(name=name).on_conflict_do_nothing())
    return session.scalars(select(Project).where(Project.name == name)).one()


@router.get("/scans", response_model=schemas.ScanPage)
def list_scans(
    session: SessionDep,
    project_id: int | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    """Scans, newest first."""
    query = select(Scan)
    if project_id is not None:
        query = query.where(Scan.project_id == project_id)
    total = session.scalar(select(func.count()).select_from(query.subquery()))
    page = query.order_by(Scan.created_at.desc(), Scan.id).limit(limit).offset(offset)
    return {"items": session.scalars(page).all(), "total": total}


@router.get("/scans/{scan_id}", response_model=schemas.ScanDetailOut)
def get_scan(scan_id: UUID, session: SessionDep):
    """One scan with everything it found."""
    scan = session.get(Scan, scan_id, options=[selectinload(Scan.findings)])
    if scan is None:
        raise HTTPException(404, "This scan does not exist.")
    return scan


@router.delete("/scans/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(scan_id: UUID, session: SessionDep) -> None:
    session.execute(delete(Scan).where(Scan.id == scan_id))
    session.commit()


@router.get("/projects", response_model=list[schemas.ProjectOut])
def list_projects(session: SessionDep):
    """Projects, the most recently scanned first."""
    return _projects(session)


@router.get("/projects/{project_id}", response_model=schemas.ProjectOut)
def get_project(project_id: int, session: SessionDep):
    projects = _projects(session, project_id)
    if not projects:
        raise HTTPException(404, "This project does not exist.")
    return projects[0]


@router.delete("/projects/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(project_id: int, session: SessionDep) -> None:
    """Delete a project and all its scans."""
    session.execute(delete(Project).where(Project.id == project_id))
    session.commit()


def _projects(session: Session, project_id: int | None = None) -> list[schemas.ProjectOut]:
    # Number the finished scans of each project from newest to oldest, to pick the first.
    ranked = (
        select(
            Scan.id,
            Scan.project_id,
            func.row_number()
            .over(partition_by=Scan.project_id, order_by=(Scan.created_at.desc(), Scan.id))
            .label("position"),
        )
        .where(Scan.status == Status.DONE)
        .subquery()
    )
    activity = (
        select(
            Scan.project_id,
            func.count().label("scan_count"),
            func.max(Scan.created_at).label("last_used"),
        )
        .group_by(Scan.project_id)
        .subquery()
    )
    latest = aliased(Scan)
    query = (
        select(Project, func.coalesce(activity.c.scan_count, 0), latest)
        .outerjoin(activity, activity.c.project_id == Project.id)
        .outerjoin(ranked, and_(ranked.c.project_id == Project.id, ranked.c.position == 1))
        .outerjoin(latest, latest.id == ranked.c.id)
        .order_by(activity.c.last_used.desc().nulls_last(), Project.id.desc())
    )
    if project_id is not None:
        query = query.where(Project.id == project_id)
    return [
        schemas.ProjectOut(
            id=project.id,
            name=project.name,
            created_at=project.created_at,
            scan_count=scan_count,
            latest_scan=scan and schemas.ScanOut.model_validate(scan),
        )
        for project, scan_count, scan in session.execute(query).unique()
    ]


@router.get("/health")
def health(session: SessionDep) -> dict[str, str]:
    """For hosting services, to check that the app and its database work."""
    session.execute(select(1))
    return {"status": "ok"}
