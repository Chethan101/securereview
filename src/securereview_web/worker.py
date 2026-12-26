"""The Celery worker, for when REDIS_URL is set.

Start it with `celery -A securereview_web.worker worker`. On Windows, add `--pool=solo`.
"""

from __future__ import annotations

from functools import cache
from uuid import UUID

from celery import Celery
from sqlalchemy.orm import Session, sessionmaker

from .config import Settings
from .database import connect
from .github import GitHubApp
from .jobs import TIME_LIMIT, run_scan

app = Celery("securereview", broker=Settings().redis_url or None)
app.conf.update(
    task_ignore_result=True,  # results go into the database
    worker_prefetch_multiplier=1,
    broker_connection_retry_on_startup=True,
    # If a worker dies, its scan is given to another one.
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    broker_transport_options={"visibility_timeout": TIME_LIMIT * 3},
    # run_scan stops itself between files. This is for a single file that hangs.
    task_time_limit=TIME_LIMIT + 60,
)


@cache
def _sessions() -> sessionmaker[Session]:
    # Connected on first use, because connections cannot be shared with forked processes.
    return connect(Settings().database_url)


@cache
def _github() -> GitHubApp | None:
    settings = Settings()
    return GitHubApp(settings) if settings.github_enabled else None


@app.task(name="securereview.scan")
def scan_task(scan_id: str) -> None:
    run_scan(_sessions(), UUID(scan_id), _github())
