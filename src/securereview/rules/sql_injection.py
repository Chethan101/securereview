from __future__ import annotations

import ast
import re

from ..models import Confidence, RuleInfo, Severity
from .base import Context, Rule, argument, describe

# Method names used by DB-API drivers, SQLAlchemy and Django.
QUERY_METHODS = {
    "execute", "executemany", "executescript", "execute_async", "exec_driver_sql", "raw",
    "fetch", "fetchrow", "fetchval", "fetch_all", "fetch_one",
}  # fmt: skip
QUERY_FUNCTIONS = {
    "sqlalchemy.text",
    "sqlalchemy.sql.text",
    "sqlalchemy.sql.expression.text",
    "pandas.read_sql",
    "pandas.read_sql_query",
    "django.db.models.expressions.RawSQL",
}
# Many objects have an `execute` method, so the text also has to look like SQL.
SQL = re.compile(
    r"\b(select\b.*\bfrom|insert\s+(or\s+\w+\s+)?into|replace\s+into|update\b.+\bset|delete\s+from"
    r"|(create|drop|alter|truncate)\s+(temp\s+|temporary\s+)?(table|index|view|database|schema|user"
    r"|role)|where\b.+(=|\blike\b|\bin\b|<|>)|order\s+by|pragma\s|grant\s.+\sto\b|union\s+select)",
    re.IGNORECASE | re.DOTALL,
)


class SqlInjection(Rule):
    info = RuleInfo(
        id="SR001",
        title="SQL injection",
        owasp="A05:2025 Injection",
        cwe="CWE-89",
        recommendation=(
            "Pass values as query parameters, so the database never reads them as SQL. Table and "
            "column names cannot be parameters: check those against a fixed list of allowed names."
        ),
        example_fix='cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
    )

    def check(self, node: ast.Call, ctx: Context) -> None:
        is_method = isinstance(node.func, ast.Attribute) and node.func.attr in QUERY_METHODS
        if not is_method and ctx.full_name(node.func) not in QUERY_FUNCTIONS:
            return
        query = argument(node, 0, "sql", "query", "statement", "operation", "text", "raw_query")
        value = ctx.value(query)
        if value.is_constant or not value.built or not SQL.search(value.text):
            return
        ctx.report(
            self,
            node,
            Severity.HIGH,
            Confidence.HIGH if value.tainted else Confidence.MEDIUM,
            f"{describe(value.holes)} is inserted directly into the SQL text. "
            "If an attacker controls it, they can change what the query does.",
            related_line=value.line,
        )
