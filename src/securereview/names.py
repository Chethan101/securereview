"""Turn names in the source back into what they were imported from."""

from __future__ import annotations

import ast


def collect_imports(tree: ast.AST) -> dict[str, str]:
    """Map each imported name to its full dotted path.

    `import subprocess as sp` gives {"sp": "subprocess"}, and
    `from os import system` gives {"system": "os.system"}.
    """
    imports: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    imports[alias.asname] = alias.name
                else:
                    root = alias.name.split(".")[0]
                    imports[root] = root
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                imports[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return imports


def dotted_name(node: ast.AST) -> str | None:
    """`a.b.c` as a string, or None if the expression is anything else."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return ".".join(reversed(parts))


def imported_name(node: ast.AST, imports: dict[str, str]) -> str | None:
    """The full path of a name that came from an import, or None for local names."""
    name = dotted_name(node)
    if name is None:
        return None
    root, _, rest = name.partition(".")
    if root not in imports:
        return None
    return f"{imports[root]}.{rest}" if rest else imports[root]
