"""Reviewing a pull request: which lines changed, and what to write about them on GitHub."""

from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from urllib.parse import quote

from securereview import Finding, ScanError, ScanResult, Severity, is_scannable
from securereview.engine import MAX_FILE_BYTES

from .github import GitHubApp, GitHubError
from .models import Scan
from .sources import SourceError

logger = logging.getLogger(__name__)

MAX_FILES = 300  # each one is a separate request to GitHub
MAX_COMMENTS = 20  # the rest is only listed in the check, to keep the pull request readable
MAX_LISTED = 100
MAX_SUMMARY = 60_000  # GitHub accepts 65,535 characters

HUNK = re.compile(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
# Only at the very end: code quoted in a comment could contain something that looks like it.
MARKER = re.compile(r"<!-- securereview:([0-9a-f]{16}) -->\s*\Z")


@dataclass
class Change:
    """What a pull request changes in one file. Line numbers are those of the new version."""

    added: set[int] = field(default_factory=set)
    shown: set[int] = field(default_factory=set)  # GitHub only allows comments on these
    is_new_file: bool = False

    def affects(self, finding: Finding) -> bool:
        return self.is_new_file or any(line in self.added for line in _lines(finding))

    def comment_line(self, finding: Finding) -> int | None:
        return next((line for line in _lines(finding) if line in self.shown), None)


def _lines(finding: Finding) -> list[int]:
    lines = [*range(finding.line, finding.end_line + 1)]
    return [*lines, finding.related_line] if finding.related_line else lines


def read_patch(patch: str) -> Change:
    """Find the added and the visible lines in a patch from GitHub."""
    change = Change()
    line = 0
    for text in patch.split("\n"):
        if match := HUNK.match(text):
            line = int(match[1])
        elif text.startswith(("+", " ")):
            change.shown.add(line)
            if text.startswith("+"):
                change.added.add(line)
            line += 1
    return change


class PullRequestReview:
    """Reads the changed files of a pull request and reports back what the scanner found."""

    def __init__(self, github: GitHubApp, scan: Scan, *, link: bool):
        self._name = scan.label.rpartition("#")[0]
        self._number = scan.pull_number
        self._commit = scan.commit
        self._report_url = f"{github.site_url}/scans/{scan.id}" if link else None
        self._repository = github.repository(scan.installation_id, self._name)
        self._changes: dict[str, Change] = {}
        self._skipped: list[ScanError] = []

    def files(self) -> Iterator[tuple[str, bytes]]:
        """The changed Python files in full, because the scanner needs to see the whole file."""
        files = list(self._repository.pages(f"/pulls/{self._number}/files"))
        # Asked after listing the files, so that the list cannot belong to a newer commit.
        if self._repository.get(f"/pulls/{self._number}")["head"]["sha"] != self._commit:
            raise SourceError("Newer commits were pushed, so this one was not reviewed.")

        for file in files:
            path, status = file["filename"], file["status"]
            if status == "removed" or not is_scannable(path):
                continue
            if "patch" in file:
                change = read_patch(file["patch"])
            elif status in {"added", "copied"}:
                change = Change()
            elif status == "modified" or file["changes"] > 0:
                self._skip(
                    path, "the change is too large for GitHub to show, so it was not checked"
                )
                continue
            else:
                continue  # only moved, or its permissions changed
            if len(self._changes) == MAX_FILES:
                self._skip(path, f"only the first {MAX_FILES} changed files are checked")
                continue
            change.is_new_file = status in {"added", "copied"}
            self._changes[path] = change
            yield path, self._repository.file(file["sha"], MAX_FILE_BYTES + 1)

    def _skip(self, path: str, reason: str) -> None:
        self._skipped.append(ScanError(path, reason))

    def publish(self, result: ScanResult) -> ScanResult:
        """Report the problems in the changed lines on GitHub, and return only those."""
        findings = [f for f in result.findings if self._changes[f.path].affects(f)]
        findings.sort(key=lambda f: (-f.severity, -f.confidence, f.path, f.line))
        result = replace(result, findings=findings, errors=[*result.errors, *self._skipped])
        self._comment(result.problems)
        self._check(_conclusion(result), _title(result), self._summary(result))
        return result

    def report_failure(self, reason: str) -> None:
        """Say on GitHub that there is no result, so that nobody mistakes this for a pass."""
        try:
            self._check(
                "cancelled",
                "The scan could not be completed",
                f"{reason}\n\nTo try again, close and reopen the pull request or push a commit.",
            )
        except GitHubError:
            logger.warning("The failure of a review could not be reported to GitHub")

    def _comment(self, findings: list[Finding]) -> None:
        known = self._reported_before()
        comments = []
        for finding in findings:
            line = self._changes[finding.path].comment_line(finding)
            if line is not None and fingerprint(finding) not in known:
                body = comment_text(finding)
                comments.append({"path": finding.path, "line": line, "side": "RIGHT", "body": body})
        if not comments:
            return
        body = f"SecureReview found {_problems(len(comments))} in the changed lines."
        if len(comments) > MAX_COMMENTS:
            body += f" The first {MAX_COMMENTS} are below. The check lists the others."
        if self._report_url:
            body += f"\n\n[Full report]({self._report_url})"
        review = {
            "commit_id": self._commit,
            "event": "COMMENT",
            "body": body,
            "comments": comments[:MAX_COMMENTS],
        }
        try:
            self._repository.post(f"/pulls/{self._number}/reviews", review)
        except GitHubError as error:
            if error.status != 422:
                raise
            # GitHub refuses the whole review if it cannot place one of the comments.
            logger.warning("GitHub refused the comments, so only the check lists the problems")

    def _reported_before(self) -> set[str]:
        """The problems that we commented on when earlier commits were pushed."""
        return {
            match[1]
            for comment in self._repository.pages(f"/pulls/{self._number}/comments")
            if comment["user"]
            and comment["user"]["login"] == self._repository.bot_name
            and (match := MARKER.search(comment["body"]))
        }

    def _check(self, conclusion: str, title: str, summary: str) -> None:
        check = {
            "name": "SecureReview",
            "head_sha": self._commit,
            "status": "completed",
            "conclusion": conclusion,
            "output": {"title": title, "summary": summary[:MAX_SUMMARY]},
        }
        if self._report_url:
            check["details_url"] = self._report_url
        self._repository.post("/check-runs", check)

    def _summary(self, result: ScanResult) -> str:
        lines = [f"Checked the changed lines in {_count(result.files_scanned, 'Python file')}."]
        if result.problems:
            lines += ["", *_listed([self._list_item(f) for f in result.problems])]
        if result.errors:
            items = [f"- {code_span(e.path)}: {code_span(e.message)}" for e in result.errors]
            lines += ["", "**Not checked**", "", *_listed(items)]
        if result.test_findings:
            lines += ["", "**In test code, which is usually harmless**", ""]
            lines += _listed([self._list_item(f) for f in result.test_findings])
        return "\n".join(lines)

    def _list_item(self, finding: Finding) -> str:
        url = f"https://github.com/{self._name}/blob/{self._commit}/{quote(finding.path)}"
        place = code_span(f"{finding.path}:{finding.line}")
        level = "" if finding.in_test_code else f"{finding.severity.name.capitalize()}: "
        return f"- **{level}{finding.title}** in [{place}]({url}#L{finding.line})"


def _listed(items: list[str]) -> list[str]:
    more = len(items) - MAX_LISTED
    return [*items[:MAX_LISTED], f"- and {more:,} more"] if more > 0 else items


def _conclusion(result: ScanResult) -> str:
    if any(finding.severity == Severity.HIGH for finding in result.problems):
        return "failure"
    return "neutral" if result.problems or result.errors else "success"


def _title(result: ScanResult) -> str:
    if result.problems:
        return f"Found {_problems(len(result.problems))} in the changed lines"
    if result.errors:
        return f"No problems found, but {_count(len(result.errors), 'file')} could not be checked"
    if result.test_findings:
        return "No problems found outside of test code"
    if result.files_scanned == 0:
        return "No Python code was changed"
    return "No problems found in the changed lines"


def _problems(count: int) -> str:
    return _count(count, "possible problem")


def _count(number: int, noun: str) -> str:
    return f"{number:,} {noun}{'' if number == 1 else 's'}"


def fingerprint(finding: Finding) -> str:
    """Recognises a problem after a new push, even if it moved to another line."""
    code = " ".join(finding.snippet.split())
    text = "\0".join((finding.rule_id, finding.path, code))
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def comment_text(finding: Finding) -> str:
    message = finding.message
    if finding.related_line:
        message += f" The string is built on line {finding.related_line}."
    return "\n\n".join(
        [
            f"**{finding.severity.name.capitalize()}: {finding.title}** "
            f"({finding.confidence.name.lower()} confidence)",
            message,
            f"**Fix:** {finding.recommendation}",
            f"```python\n{finding.example_fix}\n```",
            f"<sub>{finding.rule_id}, OWASP {finding.owasp}, {finding.cwe}. If this is not a "
            f"problem, add `# securereview: ignore[{finding.rule_id}]` to the line.</sub>",
            f"<!-- securereview:{fingerprint(finding)} -->",
        ]
    )


def code_span(text: str) -> str:
    """Show text from the pull request exactly as it is, never as formatting or a link."""
    text = " ".join(text.split())
    longest = max((len(run) for run in re.findall("`+", text)), default=0)
    fence = "`" * (longest + 1)
    space = " " if longest else ""
    return f"{fence}{space}{text}{space}{fence}"
