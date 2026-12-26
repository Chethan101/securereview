"""Scans without a login. The report is the answer, and nothing is stored."""

from threading import Event, Thread

import pytest
from sqlalchemy import func, select

from fake_github import ALICE
from securereview_web import guests
from securereview_web.database import Base
from test_api import BAD, VULNERABLE, make_zip


@pytest.fixture
def guest(visitor):
    return visitor()


def scan(browser, code=BAD, **options):
    return browser.post("/api/guest-scans", json={"code": code}, **options)


def upload(browser, name, content):
    return browser.post("/api/guest-scans/upload", files={"file": (name, content)})


def count_rows(app):
    with app.state.sessions() as session:
        return {
            table.name: session.scalar(select(func.count()).select_from(table))
            for table in Base.metadata.sorted_tables
        }


def test_the_report_is_the_same_as_with_a_login(guest, sign_in):
    response = scan(guest, VULNERABLE)
    assert response.status_code == 200, response.text
    report = response.json()
    assert (report["label"], report["high"], report["files_scanned"]) == ("pasted.py", 5, 1)

    alice = sign_in(ALICE)
    scan_id = alice.post("/api/scans", json={"code": VULNERABLE}).json()["id"]
    stored = alice.get(f"/api/scans/{scan_id}").json()
    for finding in report["findings"] + stored["findings"]:
        assert finding.pop("id")
    times = ("started_at", "finished_at")
    assert all(report[name].endswith("Z") for name in times)
    assert {k: v for k, v in report.items() if k not in times} == {
        k: v for k, v in stored.items() if k in report and k not in times
    }


def test_nothing_is_stored_and_secrets_are_hidden(guest, github_app):
    before = count_rows(github_app)
    response = scan(guest, "password = 'hunter2'\n" + BAD)
    assert response.json()["high"] == 2
    assert "hunter2" not in response.text
    assert count_rows(github_app) == before
    assert not guest.cookies
    assert guest.get("/api/scans").status_code == 401


def test_upload(guest):
    files = {"shop/app.py": BAD, "shop/tests/test_app.py": BAD, "shop/old.py": "print 1"}
    report = upload(guest, "shop.zip", make_zip(files)).json()
    assert (report["label"], report["high"], report["test_findings"]) == ("shop.zip", 1, 1)
    assert [error["path"] for error in report["file_errors"]] == ["shop/old.py"]
    assert upload(guest, "tool.py", BAD).json()["findings"][0]["path"] == "tool.py"
    assert upload(guest, "notes.txt", "x").status_code == 422


def test_repository(guest, monkeypatch):
    asked = []

    def download(name, limits):
        asked.append((name, limits))
        return make_zip({"shop-abc/app.py": BAD})

    monkeypatch.setattr(guests, "download_repository", download)
    link = {"repository": "https://github.com/Alice/Shop"}
    report = guest.post("/api/guest-scans/github", json=link).json()
    assert (report["label"], report["findings"][0]["path"]) == ("alice/shop", "app.py")
    assert asked == [("alice/shop", guests.LIMITS)]


def test_problems_are_explained(guest):
    response = scan(guest, "def f(:")
    assert response.status_code == 422
    assert "syntax error on line 1" in response.json()["detail"]
    assert "Sign in" not in response.json()["detail"]


def test_large_projects_need_a_login(guest, monkeypatch):
    monkeypatch.setattr(guests, "MAX_UPLOAD_BYTES", 1_000)
    response = upload(guest, "a.py", "#" * 1_001)
    assert response.status_code == 422
    assert "Sign in to scan larger projects." in response.json()["detail"]

    monkeypatch.setattr(guests, "MAX_UPLOAD_BYTES", 1_000_000)
    many = make_zip({f"{number}.py": "" for number in range(guests.LIMITS.files + 1)})
    assert "The limit is 1,000. Sign in" in upload(guest, "many.zip", many).json()["detail"]

    monkeypatch.setattr(guests, "SCAN_SECONDS", -1)
    assert "took longer than" in scan(guest).json()["detail"]


def test_scans_are_limited_per_visitor(guest, github_app, monkeypatch):
    github_app.state.settings.client_ip_header = "CF-Connecting-IP"
    first, second = {"CF-Connecting-IP": "192.0.2.1"}, {"CF-Connecting-IP": "192.0.2.2"}
    for _ in range(guests.Turnstile.PER_VISITOR):
        assert scan(guest, headers=first).status_code == 200
    refused = scan(guest, headers=first)
    assert refused.status_code == 429
    assert "sign in to continue" in refused.json()["detail"]
    assert scan(guest, headers=second).status_code == 200

    later = guests.time.monotonic() + 61
    monkeypatch.setattr(guests.time, "monotonic", lambda: later)
    assert scan(guest, headers=first).status_code == 200


def test_a_header_only_counts_if_the_settings_name_it(guest):
    codes = [
        scan(guest, headers={"CF-Connecting-IP": f"192.0.2.{number}"}).status_code
        for number in range(guests.Turnstile.PER_VISITOR + 1)
    ]
    assert codes == [200] * guests.Turnstile.PER_VISITOR + [429]


def test_scans_are_limited_for_all_visitors_together(guest, github_app, monkeypatch):
    monkeypatch.setattr(guests.Turnstile, "PER_MINUTE", 2)
    github_app.state.settings.client_ip_header = "CF-Connecting-IP"
    codes = [
        scan(guest, headers={"CF-Connecting-IP": f"192.0.2.{number}"}).status_code
        for number in range(3)
    ]
    assert codes == [200, 200, 429]


def test_only_a_few_visitors_scan_at_once(monkeypatch):
    monkeypatch.setattr(guests.Turnstile, "WAIT_SECONDS", 0.05)
    turnstile = guests.Turnstile()
    leave = Event()
    inside = [Event() for _ in range(turnstile.AT_ONCE)]

    def stay(entered):
        with turnstile.turn("a"):
            entered.set()
            leave.wait(10)

    threads = [Thread(target=stay, args=(entered,)) for entered in inside]
    for thread, entered in zip(threads, inside, strict=True):
        thread.start()
        assert entered.wait(10)
    with pytest.raises(guests.HTTPException) as refused, turnstile.turn("b"):
        pass
    assert refused.value.status_code == 503
    leave.set()
    for thread in threads:
        thread.join()
    with turnstile.turn("b"):
        pass


def test_a_failed_scan_gives_its_place_back(guest):
    for _ in range(guests.Turnstile.AT_ONCE + 1):
        assert scan(guest, "def f(:").status_code == 422
    assert scan(guest).status_code == 200


def test_other_websites_cannot_use_it(guest):
    assert scan(guest, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
