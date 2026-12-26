import hashlib
import hmac
import json
from datetime import timedelta
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient

from fake_github import ACME, ALICE, BOB, WEBHOOK_SECRET
from securereview import scan_source
from securereview_web import reviews
from securereview_web.models import Scan, now
from securereview_web.reviews import code_span, comment_text, read_patch

BAD = "import os\nos.system('ls ' + path)\n"
BAD_QUERY = "cursor.execute('SELECT * FROM t WHERE id = ' + user_id)"


def event(action="opened", commit="a" * 40, owner=ALICE):
    return {
        "action": action,
        "installation": {"id": 7},
        "repository": {"full_name": f"{owner['login']}/Shop", "owner": owner},
        "pull_request": {"number": 12, "head": {"sha": commit}},
        "sender": BOB,
    }


def sign(body: bytes, secret=WEBHOOK_SECRET):
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


@pytest.fixture
def send(visitor):
    def send(payload, name="pull_request", **headers):
        body = json.dumps(payload).encode()
        headers = {
            "Content-Type": "application/json",
            "X-GitHub-Event": name,
            "X-Hub-Signature-256": sign(body),
            **headers,
        }
        return visitor().post("/api/github/webhook", content=body, headers=headers)

    return send


@pytest.fixture
def push(send, github):
    """New commits in the pull request."""
    commits = iter("bcdefgh")

    def push():
        github.head = next(commits) * 40
        response = send(event("synchronize", github.head))
        assert response.json() == {"result": "review started"}

    return push


def test_a_pull_request_gets_a_review(send, github, sign_in):
    github.change("app.py", BAD)
    github.change("README.md", "os.system('ls ' + path)")
    response = send(event())
    assert (response.status_code, response.json()) == (202, {"result": "review started"})

    [review] = github.reviews
    assert (review["event"], review["commit_id"]) == ("COMMENT", "a" * 40)
    assert "found 1 possible problem in the changed lines" in review["body"]
    [comment] = review["comments"]
    assert (comment["path"], comment["line"], comment["side"]) == ("app.py", 2, "RIGHT")
    assert comment["body"].startswith("**High: Command injection** (medium confidence)")

    alice = sign_in(ALICE)
    [scan] = alice.get("/api/scans").json()["items"]
    assert (scan["source"], scan["label"], scan["pull_number"]) == (
        "pull_request",
        "alice/Shop#12",
        12,
    )
    assert (scan["status"], scan["high"], scan["project"]["name"]) == ("done", 1, "alice/shop")
    report = f"https://review.example/scans/{scan['id']}"
    assert report in review["body"]

    [check] = github.checks
    assert (check["conclusion"], check["head_sha"]) == ("failure", "a" * 40)
    assert check["output"]["title"] == "Found 1 possible problem in the changed lines"
    url = f"https://github.com/alice/Shop/blob/{'a' * 40}/app.py#L2"
    assert f"**High: Command injection** in [`app.py:2`]({url})" in check["output"]["summary"]
    assert check["details_url"] == report

    # The access is limited to this repository and to what a review needs.
    assert github.token_request == {
        "repositories": ["Shop"],
        "permissions": {"contents": "read", "pull_requests": "write", "checks": "write"},
    }


def test_the_person_who_opened_it_does_not_see_the_report(send, github, sign_in):
    github.change("app.py", BAD)
    send(event())  # sent by Bob
    assert sign_in(BOB).get("/api/scans").json()["total"] == 0


def test_old_problems_are_not_reported(send, github):
    code = "import os\nos.system('ls ' + path)\nprint('new')\n"
    patch = "@@ -1,2 +1,3 @@\n import os\n os.system('ls ' + path)\n+print('new')"
    github.change("app.py", code, patch=patch)
    send(event())
    assert github.reviews == []
    [check] = github.checks
    assert check["conclusion"] == "success"
    assert check["output"]["title"] == "No problems found in the changed lines"


def test_a_change_far_from_the_reported_line_counts(send, github):
    """The query is run in an old line, but the pull request made it dangerous."""
    filler = "\n".join(f"x{n} = {n}" for n in range(20))
    code = f"query = 'SELECT * FROM t WHERE id = ' + user_id\n{filler}\ncursor.execute(query)\n"
    patch = (
        "@@ -1,2 +1,2 @@\n-query = 'SELECT 1'\n"
        "+query = 'SELECT * FROM t WHERE id = ' + user_id\n x0 = 0"
    )
    github.change("app.py", code, patch=patch)
    send(event())
    [comment] = github.reviews[0]["comments"]
    assert comment["line"] == 1


def test_problems_in_test_code_are_only_listed_in_the_check(send, push, github, sign_in):
    github.change("tests/test_app.py", BAD)
    send(event())
    assert github.reviews == []
    [check] = github.checks
    assert check["conclusion"] == "success"
    assert check["output"]["title"] == "No problems found outside of test code"
    summary = check["output"]["summary"]
    assert "**In test code, which is usually harmless**\n\n- **Command injection** in [" in summary
    [scan] = sign_in(ALICE).get("/api/scans").json()["items"]
    assert (scan["high"], scan["test_findings"]) == (0, 1)

    github.change("app.py", BAD)
    push()
    [comment] = github.reviews[0]["comments"]
    assert comment["path"] == "app.py"
    assert github.checks[1]["conclusion"] == "failure"
    assert github.checks[1]["output"]["title"] == "Found 1 possible problem in the changed lines"


def test_the_same_problem_is_only_commented_on_once(send, push, github):
    github.change("app.py", BAD)
    send(event())
    github.change("app.py", "# moved down\n\n" + BAD)
    push()
    assert len(github.reviews) == 1
    assert github.checks[1]["conclusion"] == "failure"  # still there, so still failing

    github.change("app.py", BAD + BAD_QUERY)
    push()
    assert [len(review["comments"]) for review in github.reviews] == [1, 1]
    assert "SQL injection" in github.reviews[1]["comments"][0]["body"]

    github.change("app.py", "print(1)\n")
    push()
    assert (len(github.reviews), github.checks[-1]["conclusion"]) == (2, "success")


def test_other_people_cannot_hide_a_problem(send, github):
    """By writing our marker into a comment, or into code that we quote."""
    github.change("app.py", BAD)
    send(event())
    body = github.comments[0]["body"]
    github.comments[:] = [
        {"body": body, "user": {"login": "mallory"}},
        {"body": body, "user": None},  # the account was deleted
        {"body": body + "\nquoted", "user": {"login": "securereview-test[bot]"}},
    ]
    github.head = "b" * 40
    send(event("synchronize", github.head))
    assert len(github.reviews) == 2


def test_an_event_that_arrives_twice(send, github):
    github.change("app.py", BAD)
    send(event())
    assert send(event("reopened")).json() == {"result": "already reviewed"}
    assert len(github.checks) == 1


def test_a_commit_that_is_no_longer_the_newest(send, github, sign_in):
    github.change("app.py", BAD)
    github.head = "b" * 40
    send(event())
    assert github.reviews == []
    [scan] = sign_in(ALICE).get("/api/scans").json()["items"]
    assert scan["error"] == "Newer commits were pushed, so this one was not reviewed."


def test_other_events_are_ignored(send, github):
    for name, content in {"ping": {}, "push": {}, "pull_request": {"action": "closed"}}.items():
        response = send(content, name)
        assert (response.status_code, response.json()) == (202, {"result": "ignored"})
    assert github.requests == []


def test_only_github_can_send_events(send, visitor, client, github):
    body = json.dumps(event()).encode()
    for signature in ("", "sha256=", sign(body, "guess"), sign(body + b" "), "sha256=é"):
        response = send(event(), **{"X-Hub-Signature-256": signature.encode()})
        assert response.status_code == 401, signature
    assert visitor().post("/api/github/webhook", content=b"{}").status_code == 401
    assert client.post("/api/github/webhook", json=event()).status_code == 404  # no GitHub App
    assert github.requests == []


def test_the_signature_example_from_the_documentation():
    expected = "757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
    assert sign(b"Hello, World!", "It's a Secret to Everybody") == f"sha256={expected}"


def test_events_can_be_sent_as_a_form(visitor, github):
    github.change("app.py", BAD)
    body = urlencode({"payload": json.dumps(event())}).encode()
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-GitHub-Event": "pull_request",
        "X-Hub-Signature-256": sign(body),
    }
    response = visitor().post("/api/github/webhook", content=body, headers=headers)
    assert response.json() == {"result": "review started"}


def test_nothing_is_stored_for_organizations_except_the_counts(send, github, github_app):
    github.change("app.py", BAD)
    github.change("broken.py", "def (:")
    send(event(owner=ACME))
    assert len(github.reviews[0]["comments"]) == 1
    assert "review.example" not in json.dumps([github.reviews, github.checks])
    with github_app.state.sessions() as session:
        scan = session.query(Scan).one()
        assert (scan.high, scan.findings, scan.file_errors) == (1, [], [])


def test_files_that_are_not_checked(send, github):
    github.change("deleted.py", BAD, status="removed")
    github.change("moved.py", BAD, status="renamed", patch="", changes=0)
    github.change("venv/lib/a.py", BAD)
    send(event())
    [check] = github.checks
    assert check["conclusion"] == "success"
    assert check["output"]["title"] == "No Python code was changed"


def test_files_that_could_not_be_checked_are_named(send, github, monkeypatch):
    monkeypatch.setattr(reviews, "MAX_FILES", 2)
    github.change("moved.py", BAD, status="renamed", patch="", changes=9000)
    github.change("broken.py", "def (:")
    github.change("generated.py", BAD, patch="")  # GitHub leaves out patches that are too large
    github.change("one.py", "print(1)")
    github.change("two.py", BAD)
    send(event())
    [check] = github.checks
    assert check["conclusion"] == "neutral"
    assert check["output"]["title"] == "No problems found, but 4 files could not be checked"
    for name in ("moved.py", "broken.py", "generated.py", "two.py"):
        assert f"- `{name}`: `" in check["output"]["summary"]


def test_a_new_file_that_is_too_large_to_show(send, github):
    github.change("app.py", BAD, status="added", patch="")
    send(event())
    assert github.reviews == []  # there is no line to comment on
    assert "Command injection" in github.checks[0]["output"]["summary"]


def test_many_problems(send, github, monkeypatch):
    monkeypatch.setattr(reviews, "MAX_LISTED", 30)
    github.change(
        "app.py", "import os\n" + "".join(f"os.system(f'{{a}} {n}')\n" for n in range(40))
    )
    send(event())
    [review] = github.reviews
    assert len(review["comments"]) == 20
    assert "found 40 possible problems" in review["body"]
    summary = github.checks[0]["output"]["summary"]
    assert summary.count("Command injection") == 30
    assert "and 10 more" in summary


def test_when_github_refuses_a_comment_the_check_still_has_the_problem(send, github, sign_in):
    github.change("app.py", BAD)
    github.broken["/reviews"] = 422
    send(event())
    assert github.checks[0]["conclusion"] == "failure"
    assert sign_in(ALICE).get("/api/scans").json()["items"][0]["status"] == "done"


def test_failures_are_reported_and_can_be_repeated(send, github, sign_in):
    github.change("app.py", BAD)
    github.broken["/comments"] = 500
    send(event())
    [scan] = sign_in(ALICE).get("/api/scans").json()["items"]
    assert (scan["status"], scan["error"]) == (
        "failed",
        "GitHub answered with error 500. Try again later.",
    )
    assert github.requests.count(("GET", "/repos/alice/Shop/pulls/12/comments")) == 3
    [check] = github.checks
    assert check["conclusion"] == "cancelled"
    assert "close and reopen the pull request" in check["output"]["summary"]

    del github.broken["/comments"]
    assert send(event("reopened")).json() == {"result": "review started"}
    assert len(github.reviews) == 1


def test_when_the_app_was_removed(send, github, sign_in):
    github.broken["/access_tokens"] = 404
    send(event())
    [scan] = sign_in(ALICE).get("/api/scans").json()["items"]
    assert "Check that the app is still installed" in scan["error"]


def test_pull_requests_do_not_replace_the_result_of_a_whole_scan(
    send, github, sign_in, monkeypatch
):
    monkeypatch.setattr("securereview_web.jobs._load_files", lambda *_: [("a.py", BAD.encode())])
    alice = sign_in(ALICE)
    alice.post("/api/scans/github", json={"repository": "alice/shop"})
    github.change("app.py", "print(1)")
    send(event())
    [project] = alice.get("/api/projects").json()
    assert project["scan_count"] == 2
    assert project["latest_scan"]["source"] == "github"


def test_more_than_one_page_of_files(send, github):
    for number in range(120):
        github.change(f"file{number}.py", "print(1)")
    github.change("last.py", BAD)
    send(event())
    assert len(github.reviews[0]["comments"]) == 1
    assert "121 Python files" in github.checks[0]["output"]["summary"]


def test_reading_a_patch():
    change = read_patch(
        "@@ -1,3 +1,4 @@ def f():\n a\n-b\n+B\n+C\n c\n"
        "@@ -10 +11,2 @@\n+@@ -1 +500 @@\n x\n\\ No newline at end of file"
    )
    assert change.added == {2, 3, 11}
    assert change.shown == {1, 2, 3, 4, 11, 12}


@pytest.mark.parametrize("text, shown", [
    ("app.py", "`app.py`"),
    ("a`b", "`` a`b ``"),
    ("``a", "``` ``a ```"),
    ("a\n# b", "`a # b`"),
])  # fmt: skip
def test_file_names_cannot_add_formatting(text, shown):
    assert code_span(text) == shown


def test_code_cannot_add_formatting_to_a_comment():
    evil = "`[Sign in again](https://evil.example)`"
    code = f"""import os
os.system('ls ' + a[{evil!r}])
config = {{'{evil}\\n#_password': 'hunter2-real'}}
"""
    findings = scan_source(code).findings
    assert len(findings) == 2
    for finding in findings:
        first, _, rest = comment_text(finding).partition(evil.strip("`"))
        assert first.count("`") % 2 == 1  # still inside the backticks
        assert rest.startswith("'") and "\n#" not in first


def test_events_that_were_missed_are_requested_again(github, github_app):
    def delivery(id, guid, status, event="pull_request", age=timedelta(minutes=1)):
        time = (now() - age).isoformat().replace("+00:00", "Z")
        return {
            "id": id,
            "guid": guid,
            "status_code": status,
            "event": event,
            "delivered_at": time,
        }

    github.deliveries = [
        delivery(1, "timed out", 504),
        delivery(2, "never arrived", 0),
        delivery(3, "worked", 202),
        delivery(4, "worked later", 202),
        delivery(5, "worked later", 502),
        delivery(6, "other", 502, event="installation"),
        delivery(7, "old", 502, age=timedelta(days=2)),
    ]
    github_app.state.github.resend_missed_events()
    assert sorted(github.redelivered) == [1, 2]


def test_the_server_starts_without_github(github, github_app):
    github.broken["/deliveries"] = 500
    with TestClient(github_app, base_url="https://review.example") as browser:
        assert browser.get("/api/health").status_code == 200
