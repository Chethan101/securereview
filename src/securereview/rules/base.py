"""What every rule has in common."""

from __future__ import annotations

import ast
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, replace

from ..flow import FlowAnalyzer
from ..models import Confidence, RuleInfo, Severity
from ..values import Hole, Value


@dataclass
class Context:
    """What a rule can ask about the code, and how it reports a problem."""

    flow: FlowAnalyzer
    is_test_file: bool
    _report: Callable[..., None]

    def value(self, node: ast.AST | None) -> Value:
        return self.flow.value(node)

    def full_name(self, node: ast.AST) -> str | None:
        return self.flow.full_name(node)

    def report(
        self,
        rule: Rule,
        node: ast.AST,
        severity: Severity,
        confidence: Confidence,
        message: str,
        related_line: int | None = None,
        secret: str | None = None,
        recommendation: str | None = None,
        example_fix: str | None = None,
        matters_in_tests: bool = False,
    ) -> None:
        """Record a finding.

        `secret` is hidden wherever it appears in the results. `recommendation` and
        `example_fix` replace the rule's own where those do not fit.
        """
        info = replace(
            rule.info,
            recommendation=recommendation or rule.info.recommendation,
            example_fix=example_fix or rule.info.example_fix,
        )
        in_test_code = self.is_test_file and not matters_in_tests
        self._report(info, node, severity, confidence, message, related_line, secret, in_test_code)


class Rule(ABC):
    info: RuleInfo
    node_types: tuple[type[ast.AST], ...] = (ast.Call,)

    @abstractmethod
    def check(self, node: ast.AST, ctx: Context) -> None:
        """Inspect one node and report any problem through `ctx`."""


def argument(call: ast.Call, position: int | None, *names: str) -> ast.expr | None:
    """An argument of a call, given by position or by any of the keyword names."""
    if position is not None and len(call.args) > position:
        return call.args[position]
    return next((kw.value for kw in call.keywords if kw.arg in names), None)


def is_literal(node: ast.AST | None, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def describe(holes: tuple[Hole, ...]) -> str:
    """Name the unknown pieces of a string, user input first."""
    ordered = sorted(holes, key=lambda hole: not hole.tainted)
    names = []
    for hole in ordered[:3]:
        came_from = hole.tainted and hole.source and hole.source != hole.label
        names.append(f"`{hole.label}`" + (f" (from `{hole.source}`)" if came_from else ""))
    if len(ordered) > 3:
        names.append(f"{len(ordered) - 3} more")
    return ", ".join(names)
