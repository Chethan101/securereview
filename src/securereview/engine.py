"""Find Python files, run the rules on them and collect the results.

Scanned code is only parsed, never imported or run.
"""

from __future__ import annotations

import ast
import io
import os
import re
import tokenize
import warnings
from collections.abc import Iterator
from pathlib import Path, PurePath

from .flow import FlowAnalyzer
from .models import Confidence, Finding, RuleInfo, ScanError, ScanResult, Severity
from .names import collect_imports
from .rules import ALL_RULES, Context

SKIPPED_DIRECTORIES = {
    ".git", ".hg", ".svn", ".tox", ".nox", ".venv", "venv", "env", "__pycache__",
    "node_modules", "site-packages", "build", "dist", ".eggs", ".mypy_cache",
    ".pytest_cache", ".ruff_cache",
}  # fmt: skip
MAX_FILE_BYTES = 1_000_000
MAX_SNIPPET_LINES = 5
SUPPRESSION = re.compile(r"#\s*securereview:\s*ignore(?:\[([\w\s,]*)\])?", re.IGNORECASE)


def scan_path(path: str | Path) -> ScanResult:
    """Scan one file, or every Python file under a directory."""
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"No such file or directory: {root}")
    result = ScanResult()
    for file in _python_files(root):
        name = file.as_posix()
        try:
            if file.stat().st_size > MAX_FILE_BYTES:
                result.errors.append(ScanError(name, "file is larger than 1 MB"))
                continue
            with tokenize.open(file) as handle:  # honours `# -*- coding -*-`
                source = handle.read()
        except (OSError, SyntaxError, UnicodeDecodeError) as error:
            result.errors.append(ScanError(name, f"cannot read file: {error}"))
            continue
        result.extend(scan_source(source, name))
    return result


def scan_source(source: str, path: str = "<string>") -> ScanResult:
    """Scan Python source code held in a string."""
    result = ScanResult(files_scanned=1, lines_scanned=len(source.splitlines()))
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # such as invalid escapes in the scanned code
            tree = ast.parse(source)
        result.findings = _FileScan(source, path).run(tree)
    except SyntaxError as error:
        result.errors.append(ScanError(path, f"syntax error on line {error.lineno}: {error.msg}"))
    except (ValueError, MemoryError) as error:
        result.errors.append(ScanError(path, f"cannot parse file: {error}"))
    except RecursionError:
        result.errors.append(ScanError(path, "code is nested too deeply to analyse"))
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
            if name.endswith((".py", ".pyw")):
                yield Path(directory, name)


def _is_test_file(path: str) -> bool:
    pure = PurePath(path)
    return (
        pure.name.startswith("test_")
        or pure.name.endswith("_test.py")
        or pure.name == "conftest.py"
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

    def run(self, tree: ast.Module) -> list[Finding]:
        rules = [rule() for rule in ALL_RULES]

        def on_node(node: ast.AST, flow: FlowAnalyzer) -> None:
            for rule in rules:
                if isinstance(node, rule.node_types):
                    rule.check(node, context)

        flow = FlowAnalyzer(collect_imports(tree), on_node)
        context = Context(flow, _is_test_file(self.path), self._report)
        flow.run(tree)
        findings = [self._redact(finding) for finding in self.found.values()]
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
    ) -> None:
        if secret:
            # Kept even for suppressed findings, whose line may appear in another snippet.
            self.secrets.add(secret)
        if self._is_suppressed(rule.id, node.lineno, node.end_lineno):
            return
        # Loops are analysed twice, so keep the more certain of two equal findings.
        key = (rule.id, node.lineno, node.col_offset)
        if key in self.found and self.found[key].confidence >= confidence:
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
        )

    def _is_suppressed(self, rule_id: str, first: int, last: int) -> bool:
        for line in range(first, last + 1):
            rules = self.suppressions.get(line)
            if rules is not None and (not rules or rule_id in rules):
                return True
        return False

    def _redact(self, finding: Finding) -> Finding:
        """Hide secrets, because findings end up in logs and pull request comments."""
        snippet, message = finding.snippet, finding.message
        for secret in sorted(self.secrets, key=len, reverse=True):
            # A secret that spans lines, such as a private key, is hidden line by line.
            # The second form is how it looks when it is escaped inside a string literal.
            for part in {*secret.splitlines(), *repr(secret)[1:-1].split("\\n")}:
                if len(part) >= 4:
                    snippet = snippet.replace(part, _mask(part))
                    message = message.replace(part, _mask(part))
        return Finding(**{**vars(finding), "snippet": snippet, "message": message})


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
