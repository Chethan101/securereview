"""Running scans in the background and storing their results."""

from __future__ import annotations

import logging
import time
from collections import Counter
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import timedelta
from threading import Event
from typing import Protocol
from uuid import UUID

from sqlalchemy import and_, delete, or_, select, update
from sqlalchemy.orm import Session, sessionmaker

from securereview import ScanResult, Severity, scan_files

from .github import GitHubApp
from .models import Finding, Scan, Source, Status, Upload, User, now
from .reviews import PullRequestReview
from .sources import SourceError, TooLarge, download_repository, read_zip

logger = logging.getLogger(__name__)

TIME_LIMIT = 300  # seconds for one scan
MAX_STORED_FINDINGS = 1000
MAX_STORED_FILE_ERRORS = 100


class Stopped(Exception):
    """The server is shutting down. The scan starts again when the server does."""


class QueueUnavailable(Exception):
    pass


class Queue(Protocol):
    def start(self) -> None: ...
    def submit(self, scan_id: UUID) -> None: ...
    def stop(self) -> None: ...


class LocalQueue:
    """Runs scans in threads of the web server, so nothing else has to be installed.

    Only for a single web server process. With more than one, use CeleryQueue.
    """

    def __init__(self, sessions: sessionmaker[Session], github: GitHubApp | None = None):
        self._sessions = sessions
        self._github = github
        self._stopping = Event()
        self._threads = ThreadPoolExecutor(max_workers=2, thread_name_prefix="scan")

    def start(self) -> None:
        with self._sessions.begin() as session:
            # No scan can be running yet, so these were cut off when the server last stopped.
            session.execute(
                update(Scan).where(Scan.status == Status.RUNNING).values(status=Status.QUEUED)
            )
        for scan_id in _unfinished(self._sessions):
            self.submit(scan_id)

    def submit(self, scan_id: UUID) -> None:
        self._threads.submit(run_scan, self._sessions, scan_id, self._github, self._stopping)

    def stop(self) -> None:
        self._stopping.set()
        self._threads.shutdown(cancel_futures=True)


class CeleryQueue:
    """Hands scans to Celery workers through Redis."""

    def __init__(self, sessions: sessionmaker[Session]):
        self._sessions = sessions

    def start(self) -> None:
        # Covers scans whose message was lost. Extra messages do no harm: see _claim.
        for scan_id in _unfinished(self._sessions):
            try:
                self.submit(scan_id)
            except QueueUnavailable:
                logger.warning("Redis cannot be reached, so waiting scans were not resumed")
                return

    def submit(self, scan_id: UUID) -> None:
        from .worker import scan_task

        try:
            scan_task.apply_async((str(scan_id),), retry=False)
        except scan_task.OperationalError as error:
            raise QueueUnavailable from error

    def stop(self) -> None:
        pass


def _unfinished(sessions: sessionmaker[Session]) -> list[UUID]:
    with sessions() as session:
        query = select(Scan.id).where(Scan.status.in_([Status.QUEUED, Status.RUNNING]))
        return list(session.scalars(query.order_by(Scan.created_at)))


def run_scan(
    sessions: sessionmaker[Session],
    scan_id: UUID,
    github: GitHubApp | None = None,
    stopping: Event | None = None,
) -> None:
    """Scan the submitted code and store the result, or the reason why it failed."""
    if not _claim(sessions, scan_id):
        return
    review = None
    try:
        review = _pull_request(sessions, scan_id, github)
        if review is not None:
            files = limited(review.files(), TIME_LIMIT, stopping)
            result = review.publish(scan_files(files))
        else:
            result = scan_project(_load_files(sessions, scan_id), TIME_LIMIT, stopping)
        _store(sessions, scan_id, result)
        return
    except Stopped:
        logger.info("Scan %s was interrupted", scan_id)
        return
    except SourceError as error:
        reason = str(error)
    except Exception:
        logger.exception("Scan %s failed", scan_id)
        reason = "Something went wrong during the scan. Please try again."
    with sessions.begin() as session:
        fail_scan(session, scan_id, reason)
    if review is not None:
        review.report_failure(reason)


def _pull_request(
    sessions: sessionmaker[Session], scan_id: UUID, github: GitHubApp | None
) -> PullRequestReview | None:
    with sessions() as session:
        scan = session.get_one(Scan, scan_id)
        if scan.source != Source.PULL_REQUEST:
            return None
        owner = session.get_one(User, scan.project.owner_id)
    if github is None:
        raise SourceError("This site is no longer connected to GitHub.")
    return PullRequestReview(github, scan, link=not owner.is_organization)


def _claim(sessions: sessionmaker[Session], scan_id: UUID) -> bool:
    """Mark a scan as running. False if it is already running or finished.

    This is a single UPDATE, so of two workers that get the same scan only one succeeds.
    """
    abandoned = now() - timedelta(seconds=TIME_LIMIT * 2)
    with sessions.begin() as session:
        claimed = session.execute(
            update(Scan)
            .where(
                Scan.id == scan_id,
                or_(
                    Scan.status == Status.QUEUED,
                    and_(Scan.status == Status.RUNNING, Scan.started_at < abandoned),
                ),
            )
            .values(status=Status.RUNNING, started_at=now())
        )
        return claimed.rowcount == 1


def _load_files(sessions: sessionmaker[Session], scan_id: UUID) -> Iterable[tuple[str, bytes]]:
    with sessions() as session:
        source, label = session.execute(
            select(Scan.source, Scan.label).where(Scan.id == scan_id)
        ).one()
        content = session.scalar(select(Upload.content).where(Upload.scan_id == scan_id))
    if source == Source.GITHUB:
        return read_zip(download_repository(label), strip_root=True)
    if content is None:
        raise SourceError("The submitted code is no longer available. Please submit it again.")
    if source == Source.UPLOAD and label.lower().endswith(".zip"):
        return read_zip(content)
    return [(label, content)]


def scan_project(
    files: Iterable[tuple[str, bytes]], seconds: int, stopping: Event | None = None
) -> ScanResult:
    result = scan_files(limited(files, seconds, stopping))
    if result.files_scanned == 0:
        raise SourceError(_nothing_scanned(result))
    return result


def limited(
    files: Iterable[tuple[str, bytes]], seconds: int, stopping: Event | None = None
) -> Iterator[tuple[str, bytes]]:
    deadline = time.monotonic() + seconds
    for file in files:
        if stopping is not None and stopping.is_set():
            raise Stopped
        if time.monotonic() > deadline:
            limit = f"{seconds // 60} minutes" if seconds >= 120 else f"{seconds} seconds"
            raise TooLarge(f"The scan took longer than {limit}.")
        yield file


def _nothing_scanned(result: ScanResult) -> str:
    first = result.errors[0]
    if len(result.errors) == 1:
        return f"{first.path} could not be scanned: {first.message}"
    return (
        f"None of the {len(result.errors):,} Python files could be scanned. "
        f"The first one was {first.path}: {first.message}"
    )


def summary(result: ScanResult) -> dict[str, int]:
    counts = Counter(finding.severity for finding in result.problems)
    return {
        "files_scanned": result.files_scanned,
        "lines_scanned": result.lines_scanned,
        "high": counts[Severity.HIGH],
        "medium": counts[Severity.MEDIUM],
        "low": counts[Severity.LOW],
        "test_findings": len(result.test_findings),
        "file_error_count": len(result.errors),
    }


def list_findings(result: ScanResult) -> list[dict]:
    """The most severe first, and those in test code last."""
    findings = sorted(
        result.findings,
        key=lambda f: (f.in_test_code, -f.severity, -f.confidence, f.path, f.line, f.column),
    )
    return [_storable(finding.to_dict()) for finding in findings[:MAX_STORED_FINDINGS]]


def list_file_errors(result: ScanResult) -> list[dict]:
    return [_storable(asdict(error)) for error in result.errors[:MAX_STORED_FILE_ERRORS]]


def _store(sessions: sessionmaker[Session], scan_id: UUID, result: ScanResult) -> None:
    with sessions.begin() as session:
        scan = session.get(Scan, scan_id)
        if scan is None:
            return  # deleted while it was running
        if scan.status == Status.DONE:
            return  # done twice: an update can start the new server before the old one stops
        # Organizations cannot sign in, so nobody could see or delete what is stored for them.
        keep_details = not session.get_one(User, scan.project.owner_id).is_organization
        scan.status = Status.DONE
        scan.finished_at = now()
        for name, value in summary(result).items():
            setattr(scan, name, value)
        if keep_details:
            scan.file_errors = list_file_errors(result)
            session.add_all(Finding(scan_id=scan_id, **data) for data in list_findings(result))
        _delete_upload(session, scan_id)


def fail_scan(session: Session, scan_id: UUID, reason: str) -> None:
    session.execute(
        update(Scan)
        .where(Scan.id == scan_id)
        .values(status=Status.FAILED, finished_at=now(), error=_storable_text(reason))
    )
    _delete_upload(session, scan_id)


def _delete_upload(session: Session, scan_id: UUID) -> None:
    session.execute(delete(Upload).where(Upload.scan_id == scan_id))


def _storable(data: dict) -> dict:
    return {k: _storable_text(v) if isinstance(v, str) else v for k, v in data.items()}


def _storable_text(text: str) -> str:
    """PostgreSQL refuses NUL characters and half surrogate pairs, which code can contain."""
    return text.encode("utf-8", "backslashreplace").decode().replace("\0", "\\0")
