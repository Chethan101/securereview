import io
import json
import os
import zipfile
from pathlib import Path

import pytest
from sqlalchemy import func, select

from securereview_web import sources
from securereview_web.models import Finding, Scan, Upload

EXAMPLES = Path(__file__).parents[2] / "examples"
VULNERABLE = (EXAMPLES / "vulnerable_app.py").read_text()
BAD = "import os\nos.system('ls ' + path)\n"


def make_zip(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, content in files.items():
            archive.writestr(path, content)
    return buffer.getvalue()


def submit(client, code=BAD, **extra):
    response = client.post("/api/scans", json={"code": code, **extra})
    assert response.status_code == 202, response.text
    return client.get(f"/api/scans/{response.json()['id']}").json()


def upload(client, name, content, **data):
    return client.post("/api/scans/upload", files={"file": (name, content)}, data=data)


def test_paste_code(client):
    scan = submit(client, VULNERABLE, filename="app.py", project="Demo")
    assert scan["status"] == "done"
    assert scan["project"]["name"] == "Demo"
    assert (scan["high"], scan["medium"], scan["low"]) == (5, 0, 0)
    assert (scan["files_scanned"], scan["file_error_count"]) == (1, 0)
    assert {f["rule_id"] for f in scan["findings"]} == {
        "SR001",
        "SR002",
        "SR003",
        "SR004",
        "SR005",
    }
    assert scan["started_at"].endswith("Z") and scan["finished_at"].endswith("Z")


def test_most_severe_findings_come_first(client):
    scan = submit(client, "import hashlib, os\nhashlib.md5(x)\nos.system(y)\nos.system('a' + y)")
    found = [(f["severity"], f["confidence"]) for f in scan["findings"]]
    assert found == [("high", "medium"), ("high", "low"), ("medium", "medium")]


def test_findings_in_test_code_are_kept_apart(client):
    files = {
        "tests/test_app.py": "password = 'hunter2'\n" + BAD,
        "app.py": "import hashlib\nhashlib.md5(x)",
    }
    response = upload(client, "shop.zip", make_zip(files))
    scan = client.get(f"/api/scans/{response.json()['id']}").json()
    assert (scan["high"], scan["medium"], scan["low"], scan["test_findings"]) == (0, 1, 0, 2)
    found = [(f["path"], f["severity"], f["in_test_code"]) for f in scan["findings"]]
    assert found == [
        ("app.py", "medium", False),
        ("tests/test_app.py", "high", True),
        ("tests/test_app.py", "high", True),
    ]


def test_code_is_deleted_after_the_scan_and_secrets_are_not_stored(client, sessions):
    scan = submit(client, "password = 'hunter2'")
    assert scan["high"] == 1
    with sessions() as session:
        assert session.scalar(select(func.count()).select_from(Upload)) == 0
        stored = session.scalars(select(Finding)).one()
        assert "hunter2" not in str(vars(stored))


def test_code_with_a_syntax_error_fails_with_the_reason(client, sessions):
    scan = submit(client, "def broken(:", filename="broken.py")
    assert scan["status"] == "failed"
    assert scan["error"].startswith("broken.py could not be scanned: syntax error on line 1")
    with sessions() as session:
        assert session.scalar(select(func.count()).select_from(Upload)) == 0


def test_unexpected_errors_are_not_shown(client, monkeypatch):
    monkeypatch.setattr("securereview_web.jobs.scan_files", lambda files: 1 / 0)
    scan = submit(client)
    assert scan["status"] == "failed"
    assert "Something went wrong" in scan["error"]
    assert "division" not in scan["error"]


@pytest.mark.parametrize(
    "code",
    [
        'config = {"\\0_password": "hunter2"}',  # NUL, which PostgreSQL cannot store
        'config = {"\\ud800_password": "hunter2"}',  # half of a surrogate pair
        "café = 'ls ' + x\nimport os; os.system(café)  # 你好 🎉",
    ],
)
def test_unusual_characters_can_be_stored(client, code):
    scan = submit(client, code)
    assert scan["status"] == "done"
    assert len(scan["findings"]) == 1


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"code": ""},
        {"code": "x" * 1_000_001},
        {"code": "x", "filename": "a\nb.py"},
        {"code": "x", "project": "p" * 201},
        {"code": "x", "project": "a\0b"},
    ],
)
def test_invalid_input_is_refused(client, body):
    response = client.post("/api/scans", json=body)
    assert response.status_code in {413, 422}
    assert isinstance(response.json()["detail"], str)
    assert len(response.json()["detail"]) < 200


def test_invalid_repository_is_explained(client):
    response = client.post("/api/scans/github", json={"repository": "https://gitlab.com/a/b"})
    assert response.status_code == 422
    assert response.json()["detail"].startswith("Enter a repository like owner/name")


def test_half_surrogate_pair_in_the_request_is_refused(client):
    response = client.post(
        "/api/scans",
        content=b'{"code": "x = \'\\ud800\'"}',
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 422


def test_upload_python_file(client):
    response = upload(client, "tool.py", BAD)
    assert response.status_code == 202
    scan = client.get(f"/api/scans/{response.json()['id']}").json()
    assert (scan["project"]["name"], scan["label"], scan["high"]) == ("tool", "tool.py", 1)


def test_upload_zip(client):
    content = make_zip(
        {
            "shop/app.py": BAD,
            "shop/broken.py": "def (",
            "shop/readme.md": "hello",
            "shop/node_modules/x.py": BAD,
            "__MACOSX/shop/._app.py": "\0",
        }
    )
    response = upload(client, "shop.zip", content, project="My shop")
    scan = client.get(f"/api/scans/{response.json()['id']}").json()
    assert scan["status"] == "done"
    assert scan["project"]["name"] == "My shop"
    assert [f["path"] for f in scan["findings"]] == ["shop/app.py"]
    assert (scan["files_scanned"], scan["file_error_count"]) == (1, 1)
    assert scan["file_errors"][0]["path"] == "shop/broken.py"


@pytest.mark.parametrize("name", ["notes.txt", "", "app.py.exe"])
def test_other_file_types_are_refused(client, name):
    assert upload(client, name, "x").status_code == 422


def test_upload_name_cannot_contain_a_path(client):
    response = upload(client, "../../etc/app.py", BAD)
    assert response.json()["label"] == "app.py"


def test_large_uploads_are_refused(client):
    response = upload(client, "big.zip", b"x" * 1_100_000)
    assert response.status_code == 413
    assert "The limit is 1 MB" in response.json()["detail"]


def test_scan_github_repository(client, monkeypatch):
    downloaded = []

    def download(name):
        downloaded.append(name)
        return make_zip({"repo-abc123/pkg/app.py": BAD})

    monkeypatch.setattr("securereview_web.jobs.download_repository", download)
    response = client.post(
        "/api/scans/github", json={"repository": "https://github.com/Some-One/Repo.git"}
    )
    scan = client.get(f"/api/scans/{response.json()['id']}").json()
    assert downloaded == ["some-one/repo"]
    assert scan["project"]["name"] == "some-one/repo"
    assert [f["path"] for f in scan["findings"]] == ["pkg/app.py"]


def test_github_errors_are_shown(client, monkeypatch):
    def download(name):
        raise sources.SourceError(f"GitHub has no public repository called {name}.")

    monkeypatch.setattr("securereview_web.jobs.download_repository", download)
    response = client.post("/api/scans/github", json={"repository": "a/b"})
    scan = client.get(f"/api/scans/{response.json()['id']}").json()
    assert scan["status"] == "failed"
    assert scan["error"] == "GitHub has no public repository called a/b."


def test_list_scans(client):
    first = submit(client, project="A")
    submit(client, project="B")
    third = submit(client, "x = 1", project="A")
    page = client.get("/api/scans").json()
    assert page["total"] == 3
    assert page["items"][0]["id"] == third["id"]
    assert "findings" not in page["items"][0]

    params = {"project_id": first["project"]["id"], "limit": 1, "offset": 1}
    page = client.get("/api/scans", params=params).json()
    assert page["total"] == 2
    assert [scan["id"] for scan in page["items"]] == [first["id"]]


def test_projects_show_the_latest_finished_scan(client):
    submit(client, project="A")
    good = submit(client, "x = 1", project="A")
    submit(client, "def (", project="A")
    submit(client, "def (", project="B")
    b, a = client.get("/api/projects").json()
    assert (b["name"], b["scan_count"], b["latest_scan"]) == ("B", 1, None)
    assert (a["name"], a["scan_count"], a["latest_scan"]["id"]) == ("A", 3, good["id"])
    assert client.get(f"/api/projects/{a['id']}").json() == a


def test_delete_scan(client, sessions):
    scan = submit(client)
    assert client.delete(f"/api/scans/{scan['id']}").status_code == 204
    assert client.get(f"/api/scans/{scan['id']}").status_code == 404
    with sessions() as session:
        assert session.scalar(select(func.count()).select_from(Finding)) == 0


def test_delete_project_deletes_its_scans(client, app, sessions):
    scan = submit(client, project="A")
    app.state.queue.paused = True
    client.post("/api/scans", json={"code": BAD, "project": "A"})
    assert client.delete(f"/api/projects/{scan['project']['id']}").status_code == 204
    assert client.get("/api/projects").json() == []
    with sessions() as session:
        for table in (Scan, Finding, Upload):
            assert session.scalar(select(func.count()).select_from(table)) == 0


@pytest.mark.parametrize(
    "path",
    [
        "/api/scans/00000000-0000-0000-0000-000000000000",
        "/api/projects/999",
        "/api/nothing",
    ],
)
def test_not_found(client, path):
    response = client.get(path)
    assert response.status_code == 404
    assert response.json()["detail"]


def test_health(client):
    assert client.get("/api/health").json() == {"status": "ok"}


def test_other_host_names_are_refused(client):
    assert client.get("/api/health", headers={"Host": "evil.example"}).status_code == 400


def test_the_example_on_the_start_page_is_a_real_report(client):
    """To update it after a change to the scanner, run this test with UPDATE_EXAMPLE=1."""
    file = Path(__file__).parents[2] / "frontend" / "src" / "example-report.json"
    scan = submit(client, VULNERABLE, filename="vulnerable_app.py", project="Example")
    scan |= {"id": "example", "project": {"id": 0, "name": "Example"}}
    scan |= dict.fromkeys(("created_at", "started_at", "finished_at"), "2026-01-01T00:00:00Z")
    for number, finding in enumerate(scan["findings"]):
        finding["id"] = number
    if os.environ.get("UPDATE_EXAMPLE"):
        file.write_text(json.dumps(scan, indent=2) + "\n", encoding="utf-8", newline="\n")
    assert json.loads(file.read_text(encoding="utf-8")) == scan
