from datetime import timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import select, update

from fake_github import ALICE, BOB
from securereview_web.config import Settings
from securereview_web.models import Login, User, now

BAD = "import os\nos.system('ls ' + path)\n"
GITHUB = {
    "github_app_slug": "app",
    "github_client_id": "id",
    "github_client_secret": "secret",
    "github_private_key": "key",
    "github_webhook_secret": "secret",
}


def submit(browser, project="Demo"):
    response = browser.post("/api/scans", json={"code": BAD, "project": project})
    assert response.status_code == 202, response.text
    return response.json()


def test_signing_in_and_out(sign_in, visitor):
    assert visitor().get("/api/me").json()["user"] is None
    alice = sign_in(ALICE)
    assert alice.get("/api/me").json() == {
        "user": {"login": "alice", "avatar_url": "https://a.example/1"},
        "login_required": True,
        "install_url": "https://github.com/apps/securereview-test/installations/new",
    }
    old_cookies = dict(alice.cookies)
    assert alice.post("/api/auth/logout").status_code == 204
    assert not alice.cookies
    # The server forgets the login too, so a copy of the cookie does not work any more.
    copy = visitor()
    copy.cookies.update(old_cookies)
    assert copy.get("/api/me").json()["user"] is None


def test_login_cookie(visitor, github, github_app):
    browser = visitor()
    answer = github.visit(browser.get("/api/auth/login").headers["location"])
    cookies = browser.get("/api/auth/callback", params=answer).headers.get_list("set-cookie")
    cookie = next(c for c in cookies if c.startswith("__Host-session="))
    assert {"HttpOnly", "Secure", "SameSite=lax", "Path=/"} <= set(cookie.split("; "))
    token = cookie.split(";")[0].partition("=")[2]
    with github_app.state.sessions() as session:
        assert token not in session.scalars(select(Login.token_hash)).one()


@pytest.mark.parametrize("page, expected", [
    ("/projects/3", "/projects/3"),
    ("https://evil.example", "/"),
    ("//evil.example", "/"),
    ("/\\evil.example", "/"),
    ("/a\r\nX: y", "/"),
])  # fmt: skip
def test_people_return_to_their_page_but_never_to_another_site(visitor, github, page, expected):
    browser = visitor()
    response = browser.get("/api/auth/login", params={"next": page})
    answer = github.visit(response.headers["location"])
    response = browser.get("/api/auth/callback", params=answer)
    assert response.headers["location"] == expected


def test_login_is_refused_without_the_right_answer(visitor, github):
    def finish(browser, **changes):
        answer = github.visit(browser.get("/api/auth/login").headers["location"]) | changes
        response = browser.get("/api/auth/callback", params=answer)
        assert response.headers["location"] == "/?login=failed"
        assert browser.get("/api/me").json()["user"] is None

    finish(visitor(), state="something else")
    finish(visitor(), state="")
    finish(visitor(), code="wrong")
    finish(visitor(), code="")

    # Someone sends a victim the link that ends their own login.
    answer = github.visit(visitor().get("/api/auth/login").headers["location"])
    victim = visitor()
    response = victim.get("/api/auth/callback", params=answer)
    assert response.headers["location"] == "/?login=failed"
    victim.get("/api/auth/login")
    assert victim.get("/api/auth/callback", params=answer).headers["location"] == "/?login=failed"


def test_login_when_github_is_down(visitor, github):
    browser = visitor()
    answer = github.visit(browser.get("/api/auth/login").headers["location"])
    github.broken["/user"] = 502
    response = browser.get("/api/auth/callback", params=answer)
    assert response.headers["location"] == "/?login=failed"


def test_logins_expire(sign_in, github_app):
    alice = sign_in(ALICE)
    with github_app.state.sessions.begin() as session:
        session.execute(update(Login).values(expires_at=now() - timedelta(seconds=1)))
    assert alice.get("/api/projects").status_code == 401
    sign_in(BOB)  # cleans up
    with github_app.state.sessions() as session:
        assert session.scalars(select(Login.user_id)).all() == [BOB["id"]]


def test_a_new_name_on_github_keeps_the_account(sign_in, github_app):
    submit(sign_in(ALICE))
    renamed = sign_in(ALICE | {"login": "alice-new"})
    assert renamed.get("/api/me").json()["user"]["login"] == "alice-new"
    assert len(renamed.get("/api/projects").json()) == 1
    with github_app.state.sessions() as session:
        assert session.get(User, ALICE["id"]).login == "alice-new"


def test_every_endpoint_needs_a_login(github_app, visitor):
    public = {"/api/me", "/api/health", "/api/auth/login", "/api/auth/callback"}
    public.add("/api/github/webhook")  # has its own check
    public |= {"/api/guest-scans", "/api/guest-scans/upload", "/api/guest-scans/github"}
    checked = 0
    for path, methods in github_app.openapi()["paths"].items():
        if path in public:
            continue
        path = path.replace("{scan_id}", "0" * 8 + "-0000-4000-8000-" + "0" * 12)
        path = path.replace("{project_id}", "1")
        for method in methods:
            body = {"json": {"code": "x", "repository": "a/b"}} if method == "post" else {}
            if path.endswith("/upload"):
                body = {"files": {"file": ("a.py", b"x")}}
            response = visitor().request(method, path, **body)
            assert response.status_code == 401, (method, path)
            checked += 1
    assert checked >= 10


def test_people_only_see_their_own_scans(sign_in):
    alice, bob = sign_in(ALICE), sign_in(BOB)
    scan = submit(alice)
    project = scan["project"]["id"]
    assert submit(bob)["project"]["id"] != project  # the same name, but another project

    for path in (f"/api/scans/{scan['id']}", f"/api/projects/{project}"):
        assert alice.get(path).status_code == 200
        assert bob.get(path).status_code == 404
        assert bob.delete(path).status_code == 204  # says nothing about whether it exists
        assert alice.get(path).status_code == 200
    assert bob.get("/api/scans", params={"project_id": project}).json()["total"] == 0
    assert bob.get("/api/scans").json()["total"] == 1
    assert [p["scan_count"] for p in bob.get("/api/projects").json()] == [1]


def test_other_websites_cannot_send_requests(client):
    for origin, status in {"cross-site": 403, "same-site": 403, "same-origin": 202}.items():
        headers = {"Sec-Fetch-Site": origin}
        assert client.post("/api/scans", json={"code": BAD}, headers=headers).status_code == status
        assert client.get("/api/projects", headers=headers).status_code == 200


def test_unfinished_scans_are_limited_per_person(github_app, sign_in):
    alice, bob = sign_in(ALICE), sign_in(BOB)
    github_app.state.queue.paused = True
    for _ in range(10):
        submit(alice)
    response = alice.post("/api/scans", json={"code": BAD})
    assert response.status_code == 429
    assert "10 unfinished scans" in response.json()["detail"]
    submit(bob)


def test_without_github_everything_belongs_to_the_local_user(client):
    submit(client)
    assert client.get("/api/me").json() == {
        "user": {"login": "local", "avatar_url": ""},
        "login_required": False,
        "install_url": None,
    }
    assert client.get("/api/auth/login").status_code == 404


def make_settings(**values):
    return Settings(_env_file=None, **values)


def test_a_public_site_needs_the_login():
    with pytest.raises(ValidationError, match="example.com needs the GITHUB_ settings"):
        make_settings(public_url="https://example.com")
    settings = make_settings(public_url="https://example.com/", **GITHUB)
    assert settings.public_url == "https://example.com"
    assert "example.com" in settings.allowed_hosts


def test_incomplete_github_settings_are_refused():
    with pytest.raises(ValidationError, match="missing: GITHUB_WEBHOOK_SECRET"):
        make_settings(**GITHUB | {"github_webhook_secret": ""})


@pytest.mark.parametrize("url", ["example.com", "http://example.com", "https://example.com/app"])
def test_the_address_of_the_site_is_checked(url):
    with pytest.raises(ValidationError, match="must look like https://example.com"):
        make_settings(public_url=url, **GITHUB)
