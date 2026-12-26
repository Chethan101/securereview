import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from fastapi.testclient import TestClient

from securereview_web.app import create_app
from securereview_web.config import Settings
from securereview_web.database import Base, connect, migrate


@pytest.fixture
def site(settings):
    """The app with a built frontend."""
    (settings.frontend_dir / "assets").mkdir(parents=True)
    (settings.frontend_dir / "index.html").write_text("<title>SecureReview</title>")
    (settings.frontend_dir / "assets" / "index-abc.js").write_text("1")
    with TestClient(create_app(settings), base_url="http://localhost") as client:
        yield client


@pytest.mark.parametrize("path", ["/", "/projects/1", "/scans/some-id"])
def test_pages_get_the_frontend(site, path):
    response = site.get(path)
    assert response.status_code == 200
    assert "<title>SecureReview" in response.text
    assert response.headers["Cache-Control"] == "no-cache"
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]


def test_assets_are_cached(site):
    response = site.get("/assets/index-abc.js")
    assert "immutable" in response.headers["Cache-Control"]


@pytest.mark.parametrize("path", ["/assets/old.js", "/favicon.ico", "/api/nothing"])
def test_missing_files_are_not_replaced_by_the_frontend(site, path):
    assert site.get(path).status_code == 404


@pytest.mark.parametrize("path", ["/..%2f..%2fsecret.txt", "/%2e%2e/secret.txt"])
def test_files_outside_the_frontend_are_not_served(site, settings, path):
    (settings.frontend_dir.parent / "secret.txt").write_text("secret")
    assert "secret" not in site.get(path).text


def test_message_when_the_frontend_is_not_built(client):
    assert "npm run build" in client.get("/").text


def test_migrations_match_the_models(app, sessions):
    with sessions() as session:
        context = MigrationContext.configure(session.connection(), opts={"compare_type": True})
        assert compare_metadata(context, Base.metadata) == []


def test_settings_from_the_environment(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgres://user:p%40ss@host/db")
    monkeypatch.setenv("ALLOWED_HOSTS", "127.0.0.1, my-computer")
    settings = Settings(_env_file=None)
    assert settings.database_url == "postgresql+psycopg://user:p%40ss@host/db"
    assert settings.allowed_hosts == ["127.0.0.1", "my-computer", "localhost"]


def test_upgrading_keeps_existing_scans(tmp_path):
    """Before the login existed, projects had no owner."""
    url = f"sqlite:///{tmp_path / 'old.db'}"
    migrate(url, "0001")
    engine = connect(url).kw["bind"]
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "INSERT INTO projects (id, name, created_at) VALUES (5, 'Demo', '2026-12-01')"
        )
        connection.exec_driver_sql(
            "INSERT INTO scans (id, project_id, source, label, status, created_at, files_scanned, "
            "lines_scanned, high, medium, low, file_error_count, file_errors) VALUES "
            "('00000000000040008000000000000000', 5, 'paste', 'a.py', 'done', '2026-12-01', "
            "1, 1, 1, 0, 0, 0, '[]')"
        )
        connection.exec_driver_sql(
            "INSERT INTO findings (scan_id, rule_id, title, severity, confidence, owasp, cwe, "
            'path, "line", "column", end_line, snippet, message, recommendation, example_fix) '
            "VALUES ('00000000000040008000000000000000', 'SR003', 'Secret', 'high', 'low', "
            "'A07', 'CWE-798', 'tests/a.py', 1, 1, 1, '', '', '', '')"
        )
    engine.dispose()

    migrate(url)
    app = create_app(Settings(_env_file=None, database_url=url))
    with TestClient(app, base_url="http://localhost") as client:
        [project] = client.get("/api/projects").json()
        assert (project["id"], project["name"], project["scan_count"]) == (5, "Demo", 1)
        [scan] = client.get("/api/scans").json()["items"]
        assert (scan["high"], scan["test_findings"]) == (1, 0)
        [finding] = client.get(f"/api/scans/{scan['id']}").json()["findings"]
        assert finding["in_test_code"] is False
