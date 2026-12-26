"""The API endpoints."""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Form, HTTPException, Query, UploadFile, status
from sqlalchemy import Select, and_, delete, func, select
from sqlalchemy.orm import Session, aliased, selectinload

from . import schemas
from .dependencies import QueueDep, SessionDep, UserDep
from .models import NAME_LENGTH, Project, Scan, Source, Status, User
from .scans import check_waiting, start_scan

router = APIRouter(prefix="/api")


ACCEPTED = status.HTTP_202_ACCEPTED


@router.post("/scans", status_code=ACCEPTED, response_model=schemas.ScanOut)
def scan_code(body: schemas.CodeIn, user: UserDep, session: SessionDep, queue: QueueDep):
    """Scan pasted code."""
    check_waiting(session, user)
    return start_scan(
        session,
        queue,
        user,
        body.project or "Pasted code",
        source=Source.PASTE,
        label=body.filename or "pasted.py",
        content=body.code.encode(),
    )


@router.post("/scans/upload", status_code=ACCEPTED, response_model=schemas.ScanOut)
def scan_upload(
    file: UploadFile,
    user: UserDep,
    session: SessionDep,
    queue: QueueDep,
    project: Annotated[schemas.Name, Form()] = "",
):
    """Scan a Python file, or a zip archive of a project."""
    name = upload_name(file)
    check_waiting(session, user)
    return start_scan(
        session,
        queue,
        user,
        project or PurePosixPath(name).stem,
        source=Source.UPLOAD,
        label=name,
        content=file.file.read(),
    )


def upload_name(file: UploadFile) -> str:
    name = PurePosixPath((file.filename or "").replace("\\", "/")).name
    name = "".join(character for character in name if character.isprintable())
    if not name.lower().endswith((".py", ".pyw", ".zip")):
        raise HTTPException(422, "Choose a .py file or a .zip file.")
    if len(name) > NAME_LENGTH:
        raise HTTPException(422, f"The file name is longer than {NAME_LENGTH} characters.")
    return name


@router.post("/scans/github", status_code=ACCEPTED, response_model=schemas.ScanOut)
def scan_repository(
    body: schemas.RepositoryIn, user: UserDep, session: SessionDep, queue: QueueDep
):
    """Scan a public GitHub repository."""
    check_waiting(session, user)
    return start_scan(
        session,
        queue,
        user,
        body.repository,
        source=Source.GITHUB,
        label=body.repository,
    )


@router.get("/scans", response_model=schemas.ScanPage)
def list_scans(
    user: UserDep,
    session: SessionDep,
    project_id: int | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    """Scans, newest first."""
    query = select(Scan).where(Scan.id.in_(_scans_of(user)))
    if project_id is not None:
        query = query.where(Scan.project_id == project_id)
    total = session.scalar(select(func.count()).select_from(query.subquery()))
    page = query.order_by(Scan.created_at.desc(), Scan.id).limit(limit).offset(offset)
    return {"items": session.scalars(page).all(), "total": total}


@router.get("/scans/{scan_id}", response_model=schemas.ScanDetailOut)
def get_scan(scan_id: UUID, user: UserDep, session: SessionDep):
    """One scan with everything it found."""
    scan = session.scalar(
        select(Scan)
        .where(Scan.id == scan_id, Scan.id.in_(_scans_of(user)))
        .options(selectinload(Scan.findings))
    )
    if scan is None:
        raise HTTPException(404, "This scan does not exist.")
    return scan


@router.delete("/scans/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(scan_id: UUID, user: UserDep, session: SessionDep) -> None:
    session.execute(delete(Scan).where(Scan.id == scan_id, Scan.id.in_(_scans_of(user))))
    session.commit()


def _scans_of(user: User) -> Select[tuple[UUID]]:
    return select(Scan.id).join(Scan.project).where(Project.owner_id == user.id)


@router.get("/projects", response_model=list[schemas.ProjectOut])
def list_projects(user: UserDep, session: SessionDep):
    """Projects, the most recently scanned first."""
    return _projects(session, user)


@router.get("/projects/{project_id}", response_model=schemas.ProjectOut)
def get_project(project_id: int, user: UserDep, session: SessionDep):
    projects = _projects(session, user, project_id)
    if not projects:
        raise HTTPException(404, "This project does not exist.")
    return projects[0]


@router.delete("/projects/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(project_id: int, user: UserDep, session: SessionDep) -> None:
    """Delete a project and all its scans."""
    session.execute(delete(Project).where(Project.id == project_id, Project.owner_id == user.id))
    session.commit()


def _projects(
    session: Session, user: User, project_id: int | None = None
) -> list[schemas.ProjectOut]:
    # Number the finished scans of each project to pick the first: whole scans before pull
    # requests, which only cover a few lines, and then from newest to oldest.
    order = (Scan.source == Source.PULL_REQUEST, Scan.created_at.desc(), Scan.id)
    ranked = (
        select(
            Scan.id,
            Scan.project_id,
            func.row_number().over(partition_by=Scan.project_id, order_by=order).label("position"),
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
        .where(Project.owner_id == user.id)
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
def health() -> dict[str, str]:
    """For hosting services, to check that the app is running.

    They ask every few seconds. This leaves the database alone, so that it can go to sleep.
    """
    return {"status": "ok"}
