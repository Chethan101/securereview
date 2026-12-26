import pytest

from securereview import Severity

CIPHERS = "from cryptography.hazmat.primitives.ciphers import algorithms, modes\n"


@pytest.mark.parametrize(
    "code",
    [
        "import hashlib\nhashlib.md5(data)",
        "from hashlib import sha1\nsha1(data)",
        'import hashlib\nhashlib.new("md5", data)',
        "from Crypto.Cipher import DES\nDES.new(key)",
        "from Crypto.Cipher import AES\nAES.new(key, AES.MODE_ECB)",
        CIPHERS + "algorithms.ARC4(key)",
        CIPHERS + "modes.ECB()",
        "from cryptography.hazmat.primitives.ciphers.modes import ECB\nECB()",
        "import random\ntoken = random.randint(0, 9)",
        "import random\ntoken = ''.join(random.choice(letters) for _ in range(20))",
        "import random\ndef make_otp():\n    return random.randint(1000, 9999)",
        "import random\nsave(session_id=random.getrandbits(64))",
    ],
)
def test_vulnerable(scan, code):
    assert [f.rule_id for f in scan(code)] == ["SR004"]


@pytest.mark.parametrize(
    "code",
    [
        "import hashlib\nhashlib.sha256(data)",
        "import hashlib\nhashlib.md5(data, usedforsecurity=False)",
        'import hashlib\nhashlib.new("sha256", data)',
        "from Crypto.Cipher import AES\nAES.new(key, AES.MODE_GCM)",
        CIPHERS + "modes.GCM(iv)",
        "import random\ndelay = random.random()",
        "import secrets\ntoken = secrets.token_hex(16)",
        "import random\ntoken = random.SystemRandom().choice(letters)",
    ],
)
def test_safe(scan, code):
    assert scan(code) == []


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("import hashlib\nhashlib.md5(data)", "sha256"),
        ("import hashlib\nhashlib.md5(password)", "argon2"),
        ("from Crypto.Cipher import DES\nDES.new(key)", "AESGCM"),
        (CIPHERS + "modes.ECB()", "AESGCM"),
        ("import random\ntoken = random.random()", "secrets."),
    ],
)
def test_the_example_fits_the_problem(scan, code, expected):
    (finding,) = scan(code)
    assert expected in finding.example_fix


def test_hashing_a_password_is_more_severe(scan):
    (checksum,) = scan("import hashlib\nhashlib.md5(data)")
    (password,) = scan("import hashlib\nhashlib.md5(password.encode())")
    assert checksum.severity is Severity.MEDIUM
    assert password.severity is Severity.HIGH
