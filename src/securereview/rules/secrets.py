from __future__ import annotations

import ast
import math
import re
from collections import Counter

from ..models import Confidence, RuleInfo, Severity
from ..names import dotted_name
from .base import Context, Rule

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
PLACEHOLDER = re.compile(
    r"^(\W*|x+|none|null|true|false|undefined|todo|tbd|redacted|placeholder|(password|secret|token)s?)$"
    r"|^[<{$%].*[>})%]$|^\$\w+$|\*{3,}|\.\.\.|x{6,}"
    r"|\b(your|my|insert|replace|enter|example|dummy|sample)[ _-]"
    r"|[ _-](here|example|placeholder)\b",
    re.I,
)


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
        ast.FunctionDef, ast.AsyncFunctionDef,
    )  # fmt: skip

    def check(self, node: ast.AST, ctx: Context) -> None:
        if isinstance(node, ast.Constant):
            self._check_format(node, ctx)
            return
        for name, value in self._named_values(node):
            if isinstance(value, ast.Constant) and isinstance(value.value, (str, bytes)):
                self._check_named(name, value, ctx)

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

    def _check_named(self, name: str | None, node: ast.Constant, ctx: Context) -> None:
        if not name:
            return
        value = node.value.decode("latin-1") if isinstance(node.value, bytes) else node.value
        snake = snake_case(name)
        if PASSWORD_NAME.search(snake):
            found = looks_like_password(value) and snake_case(value) != snake
        else:
            found = bool(KEY_NAME.search(snake)) and looks_like_key(value)
        # A value in a known format is reported once, by _check_format.
        if not found or self._known_secret(value):
            return
        shown_name = name if len(name) <= 60 else name[:60] + "..."
        ctx.report(
            self,
            node,
            Severity.HIGH,
            Confidence.LOW if ctx.is_test_file else Confidence.MEDIUM,
            f"`{shown_name}` is set to a fixed value in the source code. "
            "Anyone who can read the repository can use it.",
            secret=value,
        )

    def _check_format(self, node: ast.Constant, ctx: Context) -> None:
        value = node.value.decode("latin-1") if isinstance(node.value, bytes) else node.value
        if not isinstance(value, str):
            return
        found = self._known_secret(value)
        if found is None:
            return
        kind, secret = found
        ctx.report(
            self,
            node,
            Severity.HIGH,
            Confidence.LOW if ctx.is_test_file else Confidence.HIGH,
            f"This string contains a {kind}. Anyone who can read the repository can use it.",
            secret=secret,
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
