from __future__ import annotations

import ast
import math
import re
from collections import Counter

from ..flow import inline
from ..models import Confidence, RuleInfo, Severity
from ..names import dotted_name
from .base import Context, Rule, argument

# Formats specific enough to report wherever they appear.
KNOWN_FORMATS = {
    "AWS access key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "GitHub token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b",
    "GitLab token": r"\bglpat-[A-Za-z0-9_-]{20,}",
    "Slack token": r"\bxox[abprs]-[A-Za-z0-9-]{10,}",
    "Stripe live key": r"\b[rs]k_live_[A-Za-z0-9]{16,}\b",
    "Google API key": r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])",
    "Anthropic or OpenAI API key": r"\bsk-(?:ant-|proj-)[A-Za-z0-9_-]{20,}",
    "private key": r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----\s*[A-Za-z0-9+/=]{16,}",
}
KNOWN_FORMATS = {name: re.compile(pattern) for name, pattern in KNOWN_FORMATS.items()}
# The length limit matters: without it, a long string of "a.a.a." takes minutes to search.
URL_PASSWORD = re.compile(
    r"\b[a-z][a-z0-9+.-]{0,30}://[^\s:/@]*:(?P<password>[^\s/@]+)@[\w.-]+", re.I
)

PASSWORD_NAME = re.compile(r"(^|_)(password|passwd|passphrase|pwd|pass)$")
KEY_NAME = re.compile(
    r"(^|_)(secret|secret_?key|client_secret|api_?key|api_?secret|access_?key|access_?token"
    r"|auth_?token|refresh_token|bearer_token|private_?key|encryption_key|signing_key"
    r"|secret_access_key|token)$"
)
# Keys that the app itself signs or encrypts with. Even "changeme" works as one, so any fixed
# value is a problem. For the names above, such a value is only a hint for whoever sets it up.
SIGNING_NAME = re.compile(
    r"(^|_)(secret_?key|jwt_secret|jwt_key|session_secret|cookie_secret|signing_key|encryption_key)$"
)
PLACEHOLDER = re.compile(
    r"^(\W*|x+|none|null|true|false|undefined|todo|tbd|redacted|placeholder|(password|secret|token)s?)$"
    r"|^(empty|dummy|unused|(not|no)[ _-]?(needed|required|set|used|key))$"
    r"|^[<{$%].*[>})%]$|^\$\w+$|\*{3,}|\.\.\.|x{6,}"
    r"|\b(your|my|insert|replace|enter|example|dummy|sample)[ _-]"
    r"|[ _-](here|example|placeholder)\b",
    re.I,
)

TEMPLATE = re.compile(r"^\W*$|^[<{$%].*[>})%]$|^\$\w+$")
READS_ENVIRONMENT = {"os.getenv", "os.environ.get", "decouple.config", "env", "env.str"}


def snake_case(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).replace("-", "_").lower()


def entropy(text: str) -> float:
    """Shannon entropy in bits per character. Random keys score higher than words."""
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def looks_like_password(value: str) -> bool:
    return len(value) >= 4 and not re.search(r"\s", value) and not PLACEHOLDER.search(value)


def looks_like_key(value: str) -> bool:
    return (
        len(value) >= 12
        and looks_like_password(value)
        and "://" not in value
        # Dotted, dashed or underscored words are identifiers, such as "auth.access-token".
        and not re.fullmatch(r"[A-Za-z]+([._:/-][A-Za-z]+)*", value)
        and entropy(value) >= 3
    )


def is_signing_key(name: str, value: str) -> bool:
    return (
        bool(SIGNING_NAME.search(name))
        and not re.search(r"\s", value)
        and not TEMPLATE.search(value)
        # `CONF_SECRET_KEY = "secret_key"` names a setting. It is not the key itself.
        and not name.endswith(snake_case(value))
    )


class HardcodedSecret(Rule):
    info = RuleInfo(
        id="SR003",
        title="Hardcoded secret",
        owasp="A07:2025 Authentication Failures",
        cwe="CWE-798",
        recommendation=(
            "Load the secret from an environment variable or a secrets manager. Replace the "
            "exposed value too, because it stays in the Git history after you delete the line."
        ),
        example_fix='API_KEY = os.environ["API_KEY"]',
    )
    node_types = (
        ast.Constant, ast.Assign, ast.AnnAssign, ast.keyword, ast.Dict, ast.Compare,
        ast.FunctionDef, ast.AsyncFunctionDef, ast.Call, ast.BoolOp,
    )  # fmt: skip

    def check(self, node: ast.AST, ctx: Context) -> None:
        if isinstance(node, ast.Constant):
            self._check_format(node, ctx)
            return
        if isinstance(node, (ast.Call, ast.BoolOp)):
            self._check_fallback(node, ctx)
            return
        for name, value in self._named_values(node):
            if isinstance(value, ast.Constant) and isinstance(value.value, (str, bytes)):
                # `if key == "changeme"` is how an app refuses to start with that key.
                self._check_named(name, value, ctx, is_compared=isinstance(node, ast.Compare))

    def _named_values(self, node: ast.AST) -> list[tuple[str | None, ast.expr | None]]:
        """Pairs of a name and the value given to it."""
        if isinstance(node, ast.Assign):
            return [(self._name(target), node.value) for target in node.targets]
        if isinstance(node, ast.AnnAssign):
            return [(self._name(node.target), node.value)]
        if isinstance(node, ast.keyword):
            return [(node.arg, node.value)]
        if isinstance(node, ast.Dict):
            return [(self._name(k), v) for k, v in zip(node.keys, node.values, strict=True)]
        if isinstance(node, ast.Compare):
            if len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
                left, right = node.left, node.comparators[0]
                return [(self._name(left), right), (self._name(right), left)]
            return []
        args = node.args
        positional = [*args.posonlyargs, *args.args]
        with_default = positional[len(positional) - len(args.defaults) :]
        pairs = [*zip(with_default, args.defaults, strict=True)]
        pairs += zip(args.kwonlyargs, args.kw_defaults, strict=True)
        return [(arg.arg, default) for arg, default in pairs]

    @staticmethod
    def _name(node: ast.AST | None) -> str | None:
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if isinstance(node, ast.Subscript):  # config["password"]
            return HardcodedSecret._name(node.slice)
        name = dotted_name(node) if node is not None else None
        return name.rpartition(".")[2] if name else None

    def _check_fallback(self, node: ast.Call | ast.BoolOp, ctx: Context) -> None:
        """`os.getenv("KEY", "value")` and `os.getenv("KEY") or "value"`."""
        if isinstance(node, ast.Call):
            read, fallback = node, argument(node, 1, "default")
        elif isinstance(node.op, ast.Or):
            read, fallback = node.values[0], node.values[-1]
        else:
            return
        if not isinstance(read, ast.Call) or not isinstance(fallback, ast.Constant):
            return
        if (ctx.full_name(read.func) or dotted_name(read.func)) not in READS_ENVIRONMENT:
            return
        name, value = self._name(argument(read, 0, "key", "var")), fallback.value
        if not name or not isinstance(value, str) or self._known_secret(value):
            return

        snake = snake_case(name)
        if signs := is_signing_key(snake, value):
            effect = "Anyone who can read the repository can then fake logins or other signed data."
        elif looks_like_password(value) and (PASSWORD_NAME.search(snake) or KEY_NAME.search(snake)):
            effect = "Anyone who can read the repository then knows it."
        else:
            return
        ctx.report(
            self,
            fallback,
            Severity.HIGH if signs or looks_like_key(value) else Severity.MEDIUM,
            Confidence.LOW if ctx.is_test_file else Confidence.MEDIUM,
            f"If the environment variable `{inline(name)}` is not set, the app silently uses this "
            f"fixed value. {effect}",
            secret=value if value not in name else None,
            recommendation=(
                "Remove the fixed value, so that the app stops with an error when the variable "
                "is missing."
            ),
            example_fix=f'{name} = os.environ["{name}"]' if name.isidentifier() else None,
        )

    def _check_named(
        self, name: str | None, node: ast.Constant, ctx: Context, *, is_compared: bool
    ) -> None:
        if not name:
            return
        value = node.value.decode("latin-1") if isinstance(node.value, bytes) else node.value
        snake = snake_case(name)
        if PASSWORD_NAME.search(snake):
            found = looks_like_password(value) and snake_case(value) != snake
        else:
            found = bool(KEY_NAME.search(snake)) and looks_like_key(value)
            found = found or (is_signing_key(snake, value) and not is_compared)
        # A value in a known format is reported once, by _check_format.
        if not found or self._known_secret(value):
            return
        ctx.report(
            self,
            node,
            Severity.HIGH,
            Confidence.LOW if ctx.is_test_file else Confidence.MEDIUM,
            f"`{inline(name)}` is set to a fixed value in the source code. "
            "Anyone who can read the repository can use it.",
            secret=value if value not in name else None,
        )

    def _check_format(self, node: ast.Constant, ctx: Context) -> None:
        value = node.value.decode("latin-1") if isinstance(node.value, bytes) else node.value
        if not isinstance(value, str):
            return
        found = self._known_secret(value)
        if found is None:
            return
        kind, secret = found
        # A key of another service works for anyone, no matter in which file it is.
        is_service_key = kind in KNOWN_FORMATS and kind != "private key"
        confidence = Confidence.HIGH
        if ctx.is_test_file:
            confidence = Confidence.MEDIUM if is_service_key else Confidence.LOW
        ctx.report(
            self,
            node,
            Severity.HIGH,
            confidence,
            f"This string contains a {kind}. Anyone who can read the repository can use it.",
            secret=secret,
            matters_in_tests=is_service_key,
        )

    @staticmethod
    def _known_secret(value: str) -> tuple[str, str] | None:
        """The kind of secret in a string and the secret itself."""
        for kind, pattern in KNOWN_FORMATS.items():
            match = pattern.search(value)
            if match and not PLACEHOLDER.search(match[0].replace("-----", "")):
                return kind, match[0]
        match = URL_PASSWORD.search(value)
        if match and looks_like_password(match["password"]) and "{" not in match["password"]:
            return "password inside a URL", match["password"]
        return None
