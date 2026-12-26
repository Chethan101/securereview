"""Find Python files, run the rules on them and collect the results.

Scanned code is only parsed, never imported or run.
"""

from __future__ import annotations

import ast
import io
import os
import re
import time
import tokenize
import warnings
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import replace
from pathlib import Path, PurePath

from .flow import FlowAnalyzer
from .models import Confidence, Finding, RuleInfo, ScanError, ScanResult, Severity
from .names import collect_imports
from .rules import ALL_RULES, Context

SKIPPED_DIRECTORIES = {
    ".git", ".hg", ".svn", ".tox", ".nox", ".venv", "venv", "env", "__pycache__",
    "node_modules", "site-packages", "build", "dist", ".eggs", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "__MACOSX",
}  # fmt: skip
PYTHON_SUFFIXES = (".py", ".pyw")
MAX_FILE_BYTES = 1_000_000
# Uploaded code can be written to keep the scanner busy, so the work per file is limited.
MAX_CPU_SECONDS = 20
MAX_FINDINGS = 1000
MAX_SNIPPET_LINES = 5
MAX_SNIPPET_WIDTH = 300
SUPPRESSION = re.compile(r"#\s*securereview:\s*ignore(?:\[([\w\s,]*)\])?", re.IGNORECASE)


class TooSlow(Exception):
    pass


def scan_path(path: str | Path) -> ScanResult:
    """Scan one file, or every Python file under a directory."""
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"No such file or directory: {root}")
    result = ScanResult()
    for file in _python_files(root):
        name = file.as_posix()
        try:
            with file.open("rb") as handle:
                content = handle.read(MAX_FILE_BYTES + 1)
        except OSError as error:
            result.errors.append(ScanError(name, f"cannot read file: {error}"))
            continue
        result.extend(scan_bytes(content, name))
    return result


def scan_files(files: Iterable[tuple[str, bytes]]) -> ScanResult:
    """Scan files that are already in memory, given as pairs of a path and its content."""
    result = ScanResult()
    for path, content in files:
        result.extend(scan_bytes(content, path))
    return result


def is_scannable(path: str | PurePath) -> bool:
    """Whether a file found inside a project should be scanned."""
    pure = PurePath(path)
    return pure.suffix in PYTHON_SUFFIXES and not SKIPPED_DIRECTORIES.intersection(pure.parts[:-1])


def scan_bytes(content: bytes, path: str = "<string>") -> ScanResult:
    """Scan the content of a Python file, honouring a `# -*- coding -*-` line."""
    if len(content) > MAX_FILE_BYTES:
        return ScanResult(errors=[ScanError(path, "file is larger than 1 MB")])
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(content).readline)
        source = content.decode(encoding)
    except (SyntaxError, UnicodeDecodeError) as error:
        return ScanResult(errors=[ScanError(path, f"cannot read file: {error}")])
    return scan_source(source.replace("\r\n", "\n").replace("\r", "\n"), path)


def scan_source(source: str, path: str = "<string>") -> ScanResult:
    """Scan Python source code held in a string."""
    result = ScanResult(files_scanned=1, lines_scanned=len(source.splitlines()))
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # such as invalid escapes in the scanned code
            tree = ast.parse(source)
        scan = _FileScan(source, path)
        result.findings = scan.run(tree)
        if scan.has_more:
            message = f"only the first {MAX_FINDINGS:,} problems in this file are listed"
            result.errors.append(ScanError(path, message))
            return result
    except SyntaxError as error:
        result.errors.append(ScanError(path, f"syntax error on line {error.lineno}: {error.msg}"))
    except (ValueError, MemoryError) as error:
        result.errors.append(ScanError(path, f"cannot parse file: {error}"))
    except RecursionError:
        result.errors.append(ScanError(path, "code is nested too deeply to analyse"))
    except TooSlow:
        result.errors.append(
            ScanError(path, f"took more than {MAX_CPU_SECONDS} seconds to analyse")
        )
    if result.errors:
        result.files_scanned = 0
    return result


def _python_files(root: Path) -> Iterator[Path]:
    if root.is_file():
        yield root
        return
    for directory, subdirectories, files in os.walk(root):
        subdirectories[:] = sorted(d for d in subdirectories if d not in SKIPPED_DIRECTORIES)
        for name in sorted(files):
            if name.endswith(PYTHON_SUFFIXES):
                yield Path(directory, name)


def _is_test_file(path: str) -> bool:
    pure = PurePath(path)
    return (
        pure.name.startswith("test_")
        or pure.name.endswith("_test.py")
        or pure.name in {"conftest.py", "tests.py"}
        or bool({"test", "tests"} & set(pure.parts[:-1]))
    )


class _FileScan:
    def __init__(self, source: str, path: str):
        self.path = path
        # Split like the parser does. str.splitlines also splits on form feeds and others.
        self.lines = re.split(r"\r\n|\r|\n", source)
        self.suppressions = _suppressions(source)
        self.secrets: set[str] = set()
        self.found: dict[tuple[str, int, int], Finding] = {}
        self.has_more = False

    def run(self, tree: ast.Module) -> list[Finding]:
        checks = defaultdict(list)
        for rule in (rule() for rule in ALL_RULES):
            for node_type in rule.node_types:
                checks[node_type].append(rule.check)
        deadline = time.thread_time() + MAX_CPU_SECONDS
        nodes = 0

        def on_node(node: ast.AST, flow: FlowAnalyzer) -> None:
            nonlocal nodes
            nodes += 1
            if nodes % 200 == 0 and time.thread_time() > deadline:
                raise TooSlow
            for check in checks.get(type(node), ()):
                check(node, context)

        flow = FlowAnalyzer(collect_imports(tree), on_node)
        context = Context(flow, _is_test_file(self.path), self._report)
        flow.run(tree)
        secrets = self._secret_parts()
        findings = [self._redact(finding, secrets) for finding in self.found.values()]
        return sorted(findings, key=lambda f: (f.line, f.column, f.rule_id))

    def _report(
        self,
        rule: RuleInfo,
        node: ast.AST,
        severity: Severity,
        confidence: Confidence,
        message: str,
        related_line: int | None,
        secret: str | None,
        in_test_code: bool,
    ) -> None:
        if secret:
            # Kept even for suppressed findings, whose line may appear in another snippet.
            self.secrets.add(secret)
        if self._is_suppressed(rule.id, node.lineno, node.end_lineno):
            return
        # Loops are analysed twice, so keep the more certain of two equal findings.
        key = (rule.id, node.lineno, node.col_offset)
        if key in self.found:
            if self.found[key].confidence >= confidence:
                return
        elif len(self.found) >= MAX_FINDINGS:
            self.has_more = True
            return
        if related_line is not None and node.lineno <= related_line <= node.end_lineno:
            related_line = None
        last_line = min(node.end_lineno, node.lineno + MAX_SNIPPET_LINES - 1)
        self.found[key] = Finding(
            rule_id=rule.id,
            title=rule.title,
            severity=severity,
            confidence=confidence,
            owasp=rule.owasp,
            cwe=rule.cwe,
            path=self.path,
            line=node.lineno,
            column=node.col_offset + 1,
            end_line=node.end_lineno,
            snippet=_dedent(self.lines[node.lineno - 1 : last_line]),
            message=message,
            recommendation=rule.recommendation,
            example_fix=rule.example_fix,
            related_line=related_line,
            in_test_code=in_test_code,
        )

    def _is_suppressed(self, rule_id: str, first: int, last: int) -> bool:
        if last - first < len(self.suppressions):
            lines = [line for line in range(first, last + 1) if line in self.suppressions]
        else:
            lines = [line for line in self.suppressions if first <= line <= last]
        return any(not self.suppressions[n] or rule_id in self.suppressions[n] for n in lines)

    def _secret_parts(self) -> list[str]:
        """The pieces of text to hide, longest first."""
        parts: set[str] = set()
        for secret in self.secrets:
            # A secret that spans lines, such as a private key, is hidden line by line.
            # The second form is how it looks when it is escaped inside a string literal.
            parts.update(secret.splitlines(), repr(secret)[1:-1].split("\\n"))
        return sorted((part for part in parts if len(part) >= 4), key=len, reverse=True)

    @staticmethod
    def _redact(finding: Finding, secrets: list[str]) -> Finding:
        """Hide secrets, because findings end up in logs and pull request comments."""
        snippet, message = finding.snippet, finding.message
        for secret in secrets:
            if secret in snippet:
                snippet = snippet.replace(secret, _mask(secret))
            if secret in message:
                message = message.replace(secret, _mask(secret))
        # Shortened only now, because half a secret would no longer be recognised.
        snippet = "\n".join(_shorten(line) for line in snippet.split("\n"))
        return replace(finding, snippet=snippet, message=message)


def _shorten(line: str) -> str:
    return line if len(line) <= MAX_SNIPPET_WIDTH else line[:MAX_SNIPPET_WIDTH] + "..."


def _mask(secret: str) -> str:
    """Keep a few characters of long secrets, so that people can tell which one it is."""
    return f"{secret[:4]}****" if len(secret) >= 16 else "****"


def _dedent(lines: list[str]) -> str:
    margins = [len(line) - len(line.lstrip()) for line in lines if line.strip()]
    margin = min(margins, default=0)
    return "\n".join(line[margin:].rstrip() for line in lines)


def _suppressions(source: str) -> dict[int, set[str]]:
    """Lines with a `# securereview: ignore` comment. An empty set means every rule."""
    result: dict[int, set[str]] = {}
    if "securereview" not in source.lower():
        return result
    try:
        for token in tokenize.generate_tokens(io.StringIO(source).readline):
            match = SUPPRESSION.search(token.string) if token.type == tokenize.COMMENT else None
            if match:
                ids = (match[1] or "").split(",")
                result[token.start[0]] = {i.strip().upper() for i in ids if i.strip()}
    except (tokenize.TokenError, SyntaxError):
        pass  # the parser reports the problem
    return result
