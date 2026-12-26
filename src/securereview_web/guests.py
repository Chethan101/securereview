"""Scans for visitors who are not signed in.

The report is the answer to the request. Nothing is stored, neither the code nor the result.
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from threading import BoundedSemaphore, Lock
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile

from . import schemas
from .dependencies import refuse_other_websites
from .jobs import list_file_errors, list_findings, scan_project, summary
from .models import now
from .routes import upload_name
from .sources import Limits, SourceError, TooLarge, download_repository, read_zip

router = APIRouter(prefix="/api/guest-scans", dependencies=[Depends(refuse_other_websites)])

# The visitor waits for the answer, and proxies give up on a request after about 100 seconds.
SCAN_SECONDS = 45
MAX_UPLOAD_BYTES = 5_000_000
LIMITS = Limits(
    files=1_000, unpacked_bytes=5_000_000, download_bytes=20_000_000, download_seconds=20
)


@router.post("", response_model=schemas.GuestReportOut)
def scan_code(body: schemas.CodeIn, request: Request):
    """Scan pasted code."""
    name = body.filename or "pasted.py"
    return _scan(request, name, lambda: [(name, body.code.encode())])


@router.post("/upload", response_model=schemas.GuestReportOut)
def scan_upload(file: UploadFile, request: Request):
    """Scan a Python file, or a zip archive of a project."""
    name = upload_name(file)

    def load() -> Iterable[tuple[str, bytes]]:
        content = file.file.read(MAX_UPLOAD_BYTES + 1)
        if len(content) > MAX_UPLOAD_BYTES:
            raise TooLarge(f"The file is larger than {MAX_UPLOAD_BYTES // 1_000_000} MB.")
        if name.lower().endswith(".zip"):
            return read_zip(content, limits=LIMITS)
        return [(name, content)]

    return _scan(request, name, load)


@router.post("/github", response_model=schemas.GuestReportOut)
def scan_repository(body: schemas.RepositoryIn, request: Request):
    """Scan a public GitHub repository."""

    def load() -> Iterable[tuple[str, bytes]]:
        content = download_repository(body.repository, LIMITS)
        return read_zip(content, strip_root=True, limits=LIMITS)

    return _scan(request, body.repository, load)


def _scan(
    request: Request, label: str, load: Callable[[], Iterable[tuple[str, bytes]]]
) -> dict[str, Any]:
    with request.app.state.turnstile.turn(_address(request)):
        started = now()
        try:
            result = scan_project(load(), SCAN_SECONDS)
        except TooLarge as error:
            raise HTTPException(422, f"{error} Sign in to scan larger projects.") from None
        except SourceError as error:
            raise HTTPException(422, str(error)) from None
    return {
        "label": label,
        "started_at": started,
        "finished_at": now(),
        "findings": [
            {"id": number, **finding} for number, finding in enumerate(list_findings(result), 1)
        ],
        "file_errors": list_file_errors(result),
        **summary(result),
    }


def _address(request: Request) -> str:
    header = request.app.state.settings.client_ip_header
    address = request.headers.get(header) if header else None
    return address or (request.client.host if request.client else "")


class Turnstile:
    """Lets a few visitors scan at a time, so that they cannot take up the whole server.

    The addresses are only kept in memory, for a minute.
    """

    PER_VISITOR = 10  # each minute. People in one office or college can share an address
    PER_MINUTE = 30  # for all visitors together
    AT_ONCE = 2
    WAIT_SECONDS = 5

    def __init__(self) -> None:
        self._lock = Lock()
        self._recent: deque[tuple[float, str]] = deque()
        self._places = BoundedSemaphore(self.AT_ONCE)

    @contextmanager
    def turn(self, address: str) -> Iterator[None]:
        self._count(address)
        if not self._places.acquire(timeout=self.WAIT_SECONDS):
            raise HTTPException(
                503, "Other visitors are scanning right now. Please try again in a minute."
            )
        try:
            yield
        finally:
            self._places.release()

    def _count(self, address: str) -> None:
        with self._lock:
            current = time.monotonic()
            while self._recent and self._recent[0][0] <= current - 60:
                self._recent.popleft()
            used = sum(other == address for _, other in self._recent)
            if used >= self.PER_VISITOR or len(self._recent) >= self.PER_MINUTE:
                raise HTTPException(
                    429, "Too many scans without a login. Wait a minute, or sign in to continue."
                )
            self._recent.append((current, address))
