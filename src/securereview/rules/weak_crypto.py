from __future__ import annotations

import ast
import re

from ..flow import label
from ..models import Confidence, RuleInfo, Severity
from ..names import dotted_name
from .base import Context, Rule, argument, is_literal
from .secrets import snake_case

WEAK_HASHES = {
    "hashlib.md5": "MD5",
    "hashlib.sha1": "SHA-1",
    "Crypto.Hash.MD5.new": "MD5",
    "Crypto.Hash.SHA1.new": "SHA-1",
    "Cryptodome.Hash.MD5.new": "MD5",
    "Cryptodome.Hash.SHA1.new": "SHA-1",
    "cryptography.hazmat.primitives.hashes.MD5": "MD5",
    "cryptography.hazmat.primitives.hashes.SHA1": "SHA-1",
}
WEAK_CIPHER = re.compile(
    r"^(?:Crypto|Cryptodome)\.Cipher\.(DES3?|ARC2|ARC4|Blowfish|CAST)\.new$"
    r"|^cryptography\..*\.algorithms\.(TripleDES|ARC4|Blowfish|CAST5|IDEA|SEED)$"
)
ECB_MODE = re.compile(
    r"^(?:Crypto|Cryptodome)\.Cipher\.\w+\.MODE_ECB$|^cryptography\..*\.modes\.ECB$"
)
RANDOM_FUNCTION = re.compile(
    r"^random\.(random|randint|randrange|choice|choices|sample|getrandbits|randbytes|uniform)$"
)
PASSWORD = re.compile(r"passw(or)?d|passphrase|(^|_)pwd(_|$)", re.I)
SECURITY_VALUE = re.compile(
    r"(^|_)(password|passwd|token|secret|otp|nonce|salt|session_id|session_key|api_key|csrf"
    r"|verification_code|reset_code|auth_code)(_|$)"
)


AES_GCM_EXAMPLE = "nonce = os.urandom(12)\nencrypted = AESGCM(key).encrypt(nonce, data, None)"


class WeakCrypto(Rule):
    info = RuleInfo(
        id="SR004",
        title="Weak cryptography",
        owasp="A04:2025 Cryptographic Failures",
        cwe="CWE-327",
        recommendation=(
            "Use Argon2, bcrypt or scrypt for passwords, SHA-256 or better for other hashes, "
            "AES-GCM for encryption, and the secrets module for tokens. If a hash has nothing to "
            "do with security, say so with usedforsecurity=False."
        ),
        example_fix="password_hash = argon2.PasswordHasher().hash(password)",
    )
    node_types = (
        ast.Call, ast.Attribute, ast.Name, ast.Assign, ast.AnnAssign, ast.Return, ast.keyword,
    )  # fmt: skip

    def check(self, node: ast.AST, ctx: Context) -> None:
        if isinstance(node, ast.Call):
            self._check_hash(node, ctx)
            self._check_cipher(node, ctx)
        elif isinstance(node, (ast.Attribute, ast.Name)):
            if ECB_MODE.search(ctx.full_name(node) or ""):
                self._report_ecb(node, ctx)
        else:
            self._check_random(node, ctx)

    def _check_hash(self, node: ast.Call, ctx: Context) -> None:
        name = ctx.full_name(node.func)
        algorithm = WEAK_HASHES.get(name or "")
        data = argument(node, 0, "string", "data")
        if name == "hashlib.new":
            requested = argument(node, 0, "name")
            if isinstance(requested, ast.Constant):
                algorithm = {"md5": "MD5", "sha1": "SHA-1", "sha-1": "SHA-1", "md4": "MD4"}.get(
                    str(requested.value).lower()
                )
            data = argument(node, 1, "data", "string")
        if algorithm is None or is_literal(argument(node, None, "usedforsecurity"), False):
            return
        function = ctx.flow.functions[-1].name if ctx.flow.functions else ""
        hashes_password = PASSWORD.search(function) or (
            data is not None and PASSWORD.search(ast.unparse(data))
        )
        if hashes_password:
            ctx.report(
                self,
                node,
                Severity.HIGH,
                Confidence.HIGH,
                f"{algorithm} is used on a password. It is so fast that an attacker with the "
                "stored hashes can try billions of guesses per second.",
            )
        else:
            ctx.report(
                self,
                node,
                Severity.MEDIUM,
                Confidence.MEDIUM,
                f"{algorithm} is broken: two different inputs can be made to give the same hash. "
                "Do not use it for signatures, integrity checks or passwords.",
                example_fix="digest = hashlib.sha256(data).hexdigest()",
            )

    def _check_cipher(self, node: ast.Call, ctx: Context) -> None:
        match = WEAK_CIPHER.search(ctx.full_name(node.func) or "")
        if match:
            ctx.report(
                self,
                node,
                Severity.HIGH,
                Confidence.HIGH,
                f"{match[1] or match[2]} is an outdated cipher that can be broken in practice.",
                example_fix=AES_GCM_EXAMPLE,
            )

    def _report_ecb(self, node: ast.AST, ctx: Context) -> None:
        ctx.report(
            self,
            node,
            Severity.HIGH,
            Confidence.HIGH,
            "ECB mode encrypts equal blocks to equal output, so patterns in the data stay visible.",
            example_fix=AES_GCM_EXAMPLE,
        )

    def _check_random(self, node: ast.AST, ctx: Context) -> None:
        """`token = random.choice(...)`: the random module is predictable."""
        if isinstance(node, ast.Assign):
            names = [dotted_name(target) for target in node.targets]
        elif isinstance(node, ast.AnnAssign):
            names = [dotted_name(node.target)]
        elif isinstance(node, ast.keyword):
            names = [node.arg]
        else:
            names = [ctx.flow.functions[-1].name if ctx.flow.functions else None]
        purpose = next((n for n in names if n and SECURITY_VALUE.search(snake_case(n))), None)
        if purpose is None or node.value is None:
            return
        for child in ast.walk(node.value):
            if isinstance(child, ast.Call) and RANDOM_FUNCTION.search(
                ctx.full_name(child.func) or ""
            ):
                ctx.report(
                    self,
                    child,
                    Severity.HIGH,
                    Confidence.MEDIUM,
                    f"`{label(child)}` is used for `{purpose}`, but the random module is "
                    "predictable. An attacker who sees some values can work out the next ones.",
                    example_fix="token = secrets.token_urlsafe(32)",
                )
                return
