"""Tests run on SQLite. Set TEST_DATABASE_URL to an empty PostgreSQL database to use that."""

import os
import shutil

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import false

from fake_github import PRIVATE_KEY, WEBHOOK_SECRET, FakeGitHub
from securereview_web.app import create_app
from securereview_web.config import Settings
from securereview_web.database import Base, connect, migrate
from securereview_web.github import GitHubApp
from securereview_web.jobs import run_scan
from securereview_web.models import LOCAL_USER_ID


class ImmediateQueue:
    """Runs each scan at once, so that tests do not have to wait."""

    def __init__(self, sessions, github=None):
        self.sessions = sessions
        self.github = github
        self.paused = False

    def start(self):
        pass

    def submit(self, scan_id):
        if not self.paused:
            run_scan(self.sessions, scan_id, self.github)

    def stop(self):
        pass


@pytest.fixture(scope="session")
def empty_database(tmp_path_factory):
    """Creating the tables takes a second, so each test gets a copy of this file."""
    path = tmp_path_factory.mktemp("database") / "empty.db"
    migrate(f"sqlite:///{path}")
    return path


@pytest.fixture
def settings(tmp_path, empty_database):
    url = os.environ.get("TEST_DATABASE_URL")
    if url:
        migrate(url)
    else:
        url = f"sqlite:///{shutil.copy(empty_database, tmp_path / 'test.db')}"
    settings = Settings(
        _env_file=None,
        database_url=url,
        redis_url="",
        allowed_hosts=["localhost"],
        max_upload_mb=1,
        frontend_dir=tmp_path / "dist",
    )
    yield settings
    engine = connect(settings.database_url).kw["bind"]
    with engine.begin() as connection:
        for table in reversed(Base.metadata.sorted_tables):
            keep = table.c.id == LOCAL_USER_ID if table.name == "users" else false()
            connection.execute(table.delete().where(~keep))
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


@pytest.fixture
def github(monkeypatch):
    monkeypatch.setattr("securereview_web.github.RETRY_AFTER", (0, 0))
    return FakeGitHub()


@pytest.fixture
def github_app(settings, github):
    """The app as it runs online: with login, connected to GitHub and served over HTTPS."""
    settings = Settings(
        _env_file=None,
        **settings.model_dump(exclude_defaults=True, exclude={"allowed_hosts"}),
        public_url="https://review.example",
        github_app_slug="securereview-test",
        github_client_id="client-id",
        github_client_secret="client-secret",
        github_private_key=PRIVATE_KEY.replace("\n", "\\n"),  # as hosting services store it
        github_webhook_secret=WEBHOOK_SECRET,
    )
    app = create_app(settings, GitHubApp(settings, transport=httpx.MockTransport(github)))
    app.state.queue = ImmediateQueue(app.state.sessions, app.state.github)
    yield app
    app.state.sessions.kw["bind"].dispose()


@pytest.fixture
def visitor(github_app):
    """Makes browsers that are not signed in yet."""

    def make():
        return TestClient(github_app, base_url="https://review.example", follow_redirects=False)

    return make


@pytest.fixture
def sign_in(visitor, github):
    def sign_in(account):
        browser = visitor()
        github.signing_in = account
        answer = github.visit(browser.get("/api/auth/login").headers["location"])
        assert browser.get("/api/auth/callback", params=answer).headers["location"] == "/"
        return browser

    return sign_in
