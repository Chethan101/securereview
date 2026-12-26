from __future__ import annotations

import ast
import re

from ..models import Confidence, RuleInfo, Severity
from ..values import Value
from .base import Context, Rule, argument, describe, is_literal

SHELL_FUNCTIONS = {
    "os.system",
    "os.popen",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "asyncio.create_subprocess_shell",
    "asyncio.subprocess.create_subprocess_shell",
}
PROCESS_FUNCTIONS = {
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.Popen",
}
SHELL_PROGRAM = re.compile(r"(^|[/\\])(sh|bash|zsh|dash|ksh|cmd|powershell|pwsh)(\.exe)?$", re.I)
SHELL_FLAGS = {"-c", "-lc", "-ec", "/c", "/k", "-command"}


class CommandInjection(Rule):
    info = RuleInfo(
        id="SR002",
        title="Command injection",
        owasp="A05:2025 Injection",
        cwe="CWE-78",
        recommendation=(
            "Run the program without a shell by passing a list of arguments. If you need a shell, "
            "wrap each value in shlex.quote()."
        ),
        example_fix='subprocess.run(["ping", "-c", "1", host], check=True)',
    )

    def check(self, node: ast.Call, ctx: Context) -> None:
        value = self._shell_command(node, ctx)
        if value is None:
            return
        holes = tuple(hole for hole in value.holes if not hole.shell_quoted)
        if not holes:
            return
        if any(hole.tainted for hole in holes):
            confidence = Confidence.HIGH
        elif value.built:
            confidence = Confidence.MEDIUM
        else:
            # A command from elsewhere, which may well be a constant there.
            confidence = Confidence.LOW
        ctx.report(
            self,
            node,
            Severity.HIGH,
            confidence,
            f"{describe(holes)} is passed to a system shell. "
            "Characters such as `;`, `|` or `$()` in it would run extra commands.",
            related_line=value.line if value.built else None,
        )

    def _shell_command(self, node: ast.Call, ctx: Context) -> Value | None:
        """What is handed to the shell, or None if the call does not use one."""
        name = ctx.full_name(node.func)
        if name in SHELL_FUNCTIONS:
            return ctx.value(argument(node, 0, "cmd", "command"))
        if name not in PROCESS_FUNCTIONS:
            return None
        command = argument(node, 0, "args")
        if is_literal(argument(node, None, "shell"), True):
            return ctx.value(command)
        if isinstance(command, (ast.List, ast.Tuple)) and len(command.elts) >= 3:
            # ["bash", "-c", script] is a shell even without shell=True.
            program, flag, script = command.elts[:3]
            if (
                isinstance(program, ast.Constant)
                and SHELL_PROGRAM.search(str(program.value))
                and isinstance(flag, ast.Constant)
                and str(flag.value).lower() in SHELL_FLAGS
            ):
                return ctx.value(script)
        return None
