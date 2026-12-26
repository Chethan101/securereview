"""Tests run on SQLite. Set TEST_DATABASE_URL to an empty PostgreSQL database to use that."""

import os

import pytest
from fastapi.testclient import TestClient

from securereview_web.app import create_app
from securereview_web.config import Settings
from securereview_web.database import Base, connect, migrate
from securereview_web.jobs import run_scan


class ImmediateQueue:
    """Runs each scan at once, so that tests do not have to wait."""

    def __init__(self, sessions):
        self.sessions = sessions
        self.paused = False

    def start(self):
        pass

    def submit(self, scan_id):
        if not self.paused:
            run_scan(self.sessions, scan_id)

    def stop(self):
        pass


@pytest.fixture
def settings(tmp_path):
    url = os.environ.get("TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'test.db'}"
    settings = Settings(
        _env_file=None,
        database_url=url,
        redis_url="",
        allowed_hosts=["localhost"],
        max_upload_mb=1,
        frontend_dir=tmp_path / "dist",
    )
    migrate(settings.database_url)
    yield settings
    engine = connect(settings.database_url).kw["bind"]
    with engine.begin() as connection:
        for table in reversed(Base.metadata.sorted_tables):
            connection.execute(table.delete())
    engine.dispose()


@pytest.fixture
def app(settings):
    app = create_app(settings)
    app.state.queue = ImmediateQueue(app.state.sessions)
    yield app
    app.state.sessions.kw["bind"].dispose()


@pytest.fixture
def client(app):
    with TestClient(app, base_url="http://localhost") as client:
        yield client


@pytest.fixture
def sessions(app):
    return app.state.sessions
