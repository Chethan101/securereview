"""Fake tokens are assembled at run time, so that GitHub does not block pushes of this file."""

import time

import pytest

from securereview import Confidence, Severity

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


@pytest.mark.parametrize(
    "path", ["tests/helpers.py", "test_app.py", "shop/tests.py", "conftest.py"]
)
def test_made_up_passwords_in_tests_are_kept_apart(scan, path):
    (finding,) = scan('client.post("/login", data={"password": "hunter2"})', path=path)
    assert finding.in_test_code
    assert finding.confidence is Confidence.LOW
    assert not scan('password = "hunter2"', path="app/latest.py")[0].in_test_code


def test_a_real_key_of_a_service_matters_in_tests_too(scan):
    (finding,) = scan(f"connect({KNOWN['aws']!r})", path="tests/test_upload.py")
    assert not finding.in_test_code
    assert scan(f"load({KNOWN['private key']!r})", path="tests/test_tls.py")[0].in_test_code


@pytest.mark.parametrize(
    "code",
    [
        'SECRET_KEY = os.getenv("SECRET_KEY", "dev-registry-secret-change-me")',
        'SECRET_KEY = os.environ.get("SECRET_KEY", default="dev")',
        'SECRET_KEY = os.environ.get("SECRET_KEY") or "you-will-never-guess"',
        'jwt.encode(data, os.getenv("JWT_SECRET", "changeme"))',
        'SECRET_KEY = env("SECRET_KEY", default="your-secret-key")',
        'SECRET_KEY = config("SECRET_KEY", default="your-secret-key")',
        f'API_KEY = os.getenv("API_KEY", "{RANDOM}")',
    ],
)
def test_secrets_with_a_fallback_in_the_code(scan, code):
    (finding,) = scan(f"import os\nfrom decouple import config\n{code}")
    assert (finding.severity, finding.confidence) == (Severity.HIGH, Confidence.MEDIUM)
    assert "is not set, the app silently uses this fixed value" in finding.message
    assert "Remove the fixed value" in finding.recommendation
    assert ' = os.environ["' in finding.example_fix


@pytest.mark.parametrize("name", ["INTERNAL_API_KEY", "DB_PASSWORD", "ADMIN_TOKEN"])
def test_other_fallbacks_are_less_severe(scan, name):
    (finding,) = scan(f'import os\nx = os.getenv("{name}", "dev-change-me")')
    assert finding.severity is Severity.MEDIUM
    assert finding.example_fix == f'{name} = os.environ["{name}"]'
    assert "dev-change-me" not in str(finding.to_dict())


@pytest.mark.parametrize(
    "code",
    [
        'os.getenv("SECRET_KEY")',
        'os.getenv("SECRET_KEY", "")',
        'os.getenv("SECRET_KEY", None)',
        'os.getenv("SECRET_KEY", "<secret>")',
        'os.getenv("SECRET_KEY") or generate_key()',
        'os.getenv("SECRET_KEY") and "yes"',
        'os.getenv("OPENAI_API_KEY", "EMPTY")',
        'os.getenv("OPENAI_API_KEY", "not-needed")',
        'os.getenv("API_KEY", "your-api-key")',
        'os.getenv("TOKEN_URL", "https://example.com/token")',
        'os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60")',
        'form.get("password", "changeme")',
    ],
)
def test_harmless_fallbacks(scan, code):
    assert scan(f"import os\nx = {code}") == []


@pytest.mark.parametrize(
    "code",
    [
        'SECRET_KEY = "dev-secret-change-me"',
        'app.secret_key = "dev"',
        'app.config["SECRET_KEY"] = "your-secret-key"',
        'class Settings:\n    jwt_secret: str = "changeme"',
        'jwt_secret_key = "supersecret"',
    ],
)
def test_any_fixed_signing_key_is_a_problem(scan, code):
    """The app really signs with these, however unlike a key they look."""
    (finding,) = scan(code)
    assert finding.severity is Severity.HIGH


@pytest.mark.parametrize(
    "code",
    [
        'CONF_SECRET_KEY = "secret_key"',
        'SECRET_KEY = "SECRET_KEY"',
        'labels = {"secret_key": "Secret key"}',
        'SECRET_KEY = "{{ secret_key }}"',
        'SECRET_KEY = ""',
        'if SECRET_KEY == "changeme":\n    raise SystemExit',
    ],
)
def test_not_a_signing_key(scan, code):
    assert scan(code) == []
