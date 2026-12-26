"""Data types shared by the engine, the rules and the reporters."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """How bad it is if the finding is real."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3


class Confidence(IntEnum):
    """How sure the scanner is that the finding is real."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3


@dataclass(frozen=True)
class RuleInfo:
    id: str
    title: str
    owasp: str
    cwe: str
    recommendation: str
    example_fix: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    owasp: str
    cwe: str
    path: str
    line: int
    column: int  # 1-based, like the line
    end_line: int
    snippet: str
    message: str
    recommendation: str
    example_fix: str
    # Where the dangerous value was built, when that is not the reported line.
    related_line: int | None = None
    # Test code is not reachable from outside, and its passwords are usually made up.
    in_test_code: bool = False

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.name.lower()
        data["confidence"] = self.confidence.name.lower()
        return data


@dataclass(frozen=True)
class ScanError:
    """A file that could not be scanned. Reported so it is never mistaken for a clean file."""

    path: str
    message: str


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    files_scanned: int = 0
    lines_scanned: int = 0

    @property
    def problems(self) -> list[Finding]:
        """The findings that count, which are all except those in test code."""
        return [finding for finding in self.findings if not finding.in_test_code]

    @property
    def test_findings(self) -> list[Finding]:
        return [finding for finding in self.findings if finding.in_test_code]

    def extend(self, other: ScanResult) -> None:
        self.findings.extend(other.findings)
        self.errors.extend(other.errors)
        self.files_scanned += other.files_scanned
        self.lines_scanned += other.lines_scanned
