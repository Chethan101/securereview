"""Command line interface.

Exit codes: 0 = nothing at or above --fail-on, 1 = findings, 2 = wrong usage or a file could
not be scanned. Findings in test code are listed, but do not count.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from .engine import scan_path
from .models import Confidence, ScanResult, Severity
from .reporters import to_json, to_text

LEVELS = ("low", "medium", "high")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="securereview", description="Find security problems in Python code."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="scan files or folders")
    scan.add_argument("paths", nargs="+", metavar="path")
    scan.add_argument("--format", choices=("text", "json"), default="text")
    scan.add_argument("--min-severity", choices=LEVELS, default="low")
    scan.add_argument("--min-confidence", choices=LEVELS, default="low")
    scan.add_argument(
        "--fail-on",
        choices=(*LEVELS, "never"),
        default="low",
        help="lowest severity that gives exit code 1 (default: low)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        # Scanned code can hold characters that the Windows console cannot show.
        sys.stdout.reconfigure(errors="replace")

    result = ScanResult()
    for path in args.paths:
        try:
            result.extend(scan_path(path))
        except FileNotFoundError as error:
            print(f"securereview: {error}", file=sys.stderr)
            return 2

    min_severity = Severity[args.min_severity.upper()]
    min_confidence = Confidence[args.min_confidence.upper()]
    result.findings = [
        finding
        for finding in result.findings
        if finding.severity >= min_severity and finding.confidence >= min_confidence
    ]
    print(to_json(result) if args.format == "json" else to_text(result))

    if args.fail_on != "never":
        threshold = Severity[args.fail_on.upper()]
        if any(finding.severity >= threshold for finding in result.problems):
            return 1
    return 2 if result.errors else 0
