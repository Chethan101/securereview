"""The JSON that the API accepts and returns."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints

from securereview.engine import MAX_FILE_BYTES

from .models import NAME_LENGTH, Source, Status
from .sources import repository_name

Level = Literal["high", "medium", "low"]


def _printable(text: str) -> str:
    if not text.isprintable():
        raise ValueError("Names cannot contain line breaks or other control characters")
    return text


Name = Annotated[
    str,
    StringConstraints(strip_whitespace=True, max_length=NAME_LENGTH),
    AfterValidator(_printable),
]


class CodeIn(BaseModel):
    code: str = Field(min_length=1, max_length=MAX_FILE_BYTES)
    filename: Name = "pasted.py"
    project: Name = ""


class RepositoryIn(BaseModel):
    repository: Annotated[str, Field(max_length=300), AfterValidator(repository_name)]


class Output(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class ProjectRef(Output):
    id: int
    name: str


class Summary(Output):
    files_scanned: int
    lines_scanned: int
    high: int
    medium: int
    low: int
    test_findings: int
    file_error_count: int


class ScanOut(Summary):
    id: UUID
    project: ProjectRef
    source: Source
    label: str
    pull_number: int | None
    commit: str | None
    status: Status
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class UserOut(Output):
    login: str
    avatar_url: str


class MeOut(BaseModel):
    user: UserOut | None
    login_required: bool  # False if the site only runs on this computer
    install_url: str | None  # where to add the GitHub App to a repository


class FindingOut(Output):
    id: int
    rule_id: str
    title: str
    severity: Level
    confidence: Level
    owasp: str
    cwe: str
    path: str
    line: int
    column: int
    end_line: int
    snippet: str
    message: str
    recommendation: str
    example_fix: str
    related_line: int | None
    in_test_code: bool


class FileErrorOut(Output):
    path: str
    message: str


class ScanDetailOut(ScanOut):
    file_errors: list[FileErrorOut]
    findings: list[FindingOut]


class GuestReportOut(Summary):
    """A scan that is not stored, so it has no address and no project."""

    label: str
    started_at: datetime
    finished_at: datetime
    file_errors: list[FileErrorOut]
    findings: list[FindingOut]


class ScanPage(BaseModel):
    items: list[ScanOut]
    total: int


class ProjectOut(ProjectRef):
    created_at: datetime
    scan_count: int
    # The newest scan that finished, so a failed or running one does not hide the results.
    latest_scan: ScanOut | None
