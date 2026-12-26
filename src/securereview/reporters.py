"""Turn scan results into text for people or JSON for programs."""

from __future__ import annotations

import json
from collections import Counter

from .models import ScanResult, Severity


def to_json(result: ScanResult) -> str:
    return json.dumps(
        {
            "findings": [finding.to_dict() for finding in result.findings],
            "errors": [vars(error) for error in result.errors],
            "files_scanned": result.files_scanned,
            "lines_scanned": result.lines_scanned,
        },
        indent=2,
    )


def to_text(result: ScanResult) -> str:
    blocks = []
    for finding in result.problems:
        lines = [
            f"{finding.path}:{finding.line}:{finding.column}",
            f"  {finding.severity.name} {finding.title} [{finding.rule_id}]"
            f"  ({finding.confidence.name.lower()} confidence)",
            f"  {finding.owasp}, {finding.cwe}",
            "",
            *(f"    {line}" for line in finding.snippet.splitlines()),
            "",
            f"  Why:  {finding.message}",
        ]
        if finding.related_line:
            lines.append(f"        The string is built on line {finding.related_line}.")
        lines += [
            f"  Fix:  {finding.recommendation}",
            f"  Example:  {finding.example_fix}",
        ]
        blocks.append("\n".join(lines))
    if result.test_findings:
        lines = [f"  {f.path}:{f.line}  {f.title} [{f.rule_id}]" for f in result.test_findings]
        blocks.append("\n".join(["In test code, which is usually harmless:", *lines]))
    if result.errors:
        errors = [f"  {error.path}: {error.message}" for error in result.errors]
        blocks.append("\n".join(["Not scanned:", *errors]))
    blocks.append(_summary(result))
    return "\n\n".join(blocks)


def _summary(result: ScanResult) -> str:
    counts = Counter(finding.severity for finding in result.problems)
    found = ", ".join(f"{counts[s]} {s.name.lower()}" for s in reversed(Severity) if counts[s])
    total = counts.total()
    issues = f"{total} issue{'' if total == 1 else 's'} ({found})" if total else "No issues found"
    files = f"{result.files_scanned} file{'' if result.files_scanned == 1 else 's'}"
    in_tests = len(result.test_findings)
    more = f" {in_tests} more in test code." if in_tests else ""
    return f"{issues} in {files}, {result.lines_scanned} lines.{more}"
