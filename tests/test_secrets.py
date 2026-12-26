"""Fake tokens are assembled at run time, so that GitHub does not block pushes of this file."""

import time

import pytest

from securereview import Confidence

RANDOM = "q7Rz2LmX9vKp4TnB8wYc"
KNOWN = {
    "aws": "AKIA" + "Q7RZ2LMX9VKP4TNB",
    "github": "ghp_" + "a8Rz2LmX9vKp4TnB8wYcQ7dF3gH5jK1sW6eU",
    "slack": "xoxb-" + "1234567890-abcdefGHIJ",
    "stripe": "sk_live_" + RANDOM,
    "google": "AIza" + "SyQ7Rz2LmX9vKp4TnB8wYcQ7dF3gH5jK1sW",
    "private key": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAq7Rz2LmX9vKp",
}


@pytest.mark.parametrize("secret", KNOWN.values(), ids=KNOWN.keys())
def test_known_formats_are_found_under_any_name(scan, secret):
    (finding,) = scan(f"connect({secret!r})")
    assert finding.rule_id == "SR003"
    assert finding.confidence is Confidence.HIGH


@pytest.mark.parametrize(
    "code",
    [
        'password = "hunter2"',
        'DB_PASSWORD: str = "hunter2"',
        'self.password = "hunter2"',
        'connect(user="admin", password="hunter2")',
        'config = {"password": "hunter2"}',
        'config["password"] = "hunter2"',
        'if password == "hunter2":\n    pass',
        'def connect(password="hunter2"):\n    pass',
        f'API_KEY = "{RANDOM}"',
        f'apiKey = "{RANDOM}"',
        'URL = "postgres://admin:hunter2@db.internal/app"',
    ],
)
def test_named_secrets(scan, code):
    assert [f.rule_id for f in scan(code)] == ["SR003"]


@pytest.mark.parametrize(
    "code",
    [
        'password = os.environ["DB_PASSWORD"]',
        'password = ""',
        'password = "<your-password>"',
        'password = "${DB_PASSWORD}"',
        'API_KEY = "your-api-key-goes-here"',
        'fields = {"password": "password"}',
        'PASSWORD_ERROR = "Wrong password"',
        'password = "Enter your password"',
        'token_type = "bearer"',
        'token = "access_token"',
        'TOKEN_URL = "https://example.com/oauth/token"',
        'monkey = "q7Rz2LmX9vKp4TnB8wYc"',
        'URL = "postgres://localhost:5432/app"',
        'url = f"postgres://{user}:{password}@localhost/app"',
        'if password == "":\n    pass',
    ],
)
def test_not_secrets(scan, code):
    assert scan(code) == []


@pytest.mark.parametrize("secret", [*KNOWN.values(), "hunter2", RANDOM])
def test_secrets_never_appear_in_results(scan, secret):
    findings = scan(f"password = {secret!r}")
    assert findings
    for finding in findings:
        for part in repr(secret)[1:-1].split("\\n"):
            assert part not in str(finding.to_dict())


def test_secret_is_hidden_in_other_findings_on_the_same_line(scan):
    findings = scan("import os\nos.system(f\"mysql -p{x}\"); password = 'hunter2'")
    findings += scan("import os\nos.system(run(x, password='hunter2'))")
    assert {f.rule_id for f in findings} == {"SR002", "SR003"}
    assert "hunter2" not in str([f.to_dict() for f in findings])


@pytest.mark.parametrize("text", ["a." * 50_000, "a://b:" * 20_000, "-----BEGIN A " * 10_000])
def test_hostile_strings_do_not_hang_the_scanner(scan, text):
    start = time.perf_counter()
    scan(f"password = {text!r}")
    assert time.perf_counter() - start < 2


def test_test_files_get_low_confidence(scan):
    (finding,) = scan('password = "hunter2"', path="tests/test_login.py")
    assert finding.confidence is Confidence.LOW
