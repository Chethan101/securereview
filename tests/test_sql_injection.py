import pytest

from securereview import Confidence

VULNERABLE = {
    "f-string": 'cur.execute(f"SELECT * FROM users WHERE id = {uid}")',
    "concatenation": 'cur.execute("SELECT * FROM users WHERE id = " + uid)',
    "percent": "cur.execute(\"SELECT * FROM users WHERE name = '%s'\" % name)",
    "format": 'cur.execute("DELETE FROM users WHERE id = {}".format(uid))',
    "keyword argument": 'session.execute(statement=f"SELECT * FROM t WHERE a = {a}")',
    "through a variable": 'q = f"SELECT * FROM t WHERE a = {a}"\ncur.execute(q)',
    "augmented": 'q = "SELECT * FROM t WHERE a = "\nq += a\ncur.execute(q)',
    "one branch only": """
        q = "SELECT * FROM t"
        if name:
            q += " WHERE name = '" + name + "'"
        cur.execute(q)
    """,
    "grows in a loop": """
        q = "SELECT * FROM t WHERE 1=1"
        for f in filters:
            cur.execute(q)
            q += f" AND {f}"
    """,
    "list of clauses": """
        parts = []
        parts.append(f"name = '{name}'")
        cur.execute("SELECT * FROM t WHERE " + " AND ".join(parts))
    """,
    "sqlalchemy text": 'from sqlalchemy import text\nq = text(f"SELECT * FROM t WHERE a = {a}")',
    "pandas": 'import pandas as pd\npd.read_sql(f"SELECT * FROM {table}", conn)',
    "django raw": "User.objects.raw(\"SELECT * FROM u WHERE n = '%s'\" % name)",
    "async": """
        async def load(conn, uid):
            return await conn.fetchrow(f"SELECT * FROM users WHERE id = {uid}")
    """,
    "tuple assignment": 'q, n = f"SELECT * FROM t WHERE a = {a}", 1\ncur.execute(q)',
    "built in an except block": """
        q = "SELECT * FROM t"
        try:
            work()
        except ValueError as error:
            q = f"SELECT * FROM t WHERE a = '{a}'"
        cur.execute(q)
    """,
    "global changed elsewhere": """
        TABLE = "users"
        def choose(name):
            global TABLE
            TABLE = name
        def load(cur):
            cur.execute(f"SELECT * FROM {TABLE}")
    """,
    "allow-list checked on another variable": """
        if other not in ("a", "b"):
            raise ValueError
        cur.execute(f"SELECT * FROM t ORDER BY {col}")
    """,
}

SAFE = {
    "parameters": 'cur.execute("SELECT * FROM users WHERE id = %s", (uid,))',
    "constant table": 'TABLE = "users"\ndef f(cur):\n    cur.execute(f"SELECT * FROM {TABLE}")',
    "class constant": """
        class Repo:
            table = "users"
            def all(self, cur):
                cur.execute(f"SELECT * FROM {self.table}")
    """,
    "placeholders for IN": """
        marks = ", ".join(["?"] * len(ids))
        cur.execute(f"SELECT * FROM t WHERE id IN ({marks})", ids)
    """,
    "placeholders from a generator": """
        cur.execute("SELECT * FROM t WHERE id IN (%s)" % ",".join("?" for _ in ids), ids)
    """,
    "constant clauses": """
        parts = ["1=1"]
        if name:
            parts.append("name = ?")
        cur.execute("SELECT * FROM t WHERE " + " AND ".join(parts), params)
    """,
    "converted to int": 'cur.execute(f"SELECT * FROM t LIMIT {int(limit)}")',
    "numeric format": 'cur.execute("SELECT * FROM t LIMIT %d" % limit)',
    "allow-list with raise": """
        if col not in {"name", "age"}:
            raise ValueError(col)
        cur.execute(f"SELECT * FROM t ORDER BY {col}")
    """,
    "allow-list with in": """
        COLUMNS = ("name", "age")
        if col in COLUMNS:
            cur.execute(f"SELECT * FROM t ORDER BY {col}")
    """,
    "allow-list dict": """
        ORDER = {"new": "created DESC", "old": "created ASC"}
        cur.execute(f"SELECT * FROM t ORDER BY {ORDER[choice]}")
    """,
    "allow-list with not, or": """
        if not col or col not in ("name", "age"):
            return_error()
            raise ValueError
        cur.execute(f"SELECT * FROM t ORDER BY {col}")
    """,
    "loop over constants": """
        for table in ("users", "orders"):
            cur.execute(f"DELETE FROM {table}")
    """,
    "walrus and conditional": """
        order = "ASC" if up else "DESC"
        if (table := "users"):
            cur.execute(f"SELECT * FROM {table} ORDER BY name {order}")
    """,
    "not SQL": 'executor.execute(f"task {name}")',
    "unknown query": "def run(cur, query):\n    cur.execute(query)",
    "psycopg composition": """
        from psycopg2 import sql
        cur.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(table)))
    """,
}


@pytest.mark.parametrize("code", VULNERABLE.values(), ids=VULNERABLE.keys())
def test_vulnerable(scan, code):
    assert [f.rule_id for f in scan(code)] == ["SR001"]


@pytest.mark.parametrize("code", SAFE.values(), ids=SAFE.keys())
def test_safe(scan, code):
    assert scan(code) == []


def test_allow_list_does_not_leak_out_of_its_branch(scan):
    findings = scan("""
        if col in ("name", "age"):
            pass
        cur.execute(f"SELECT * FROM t ORDER BY {col}")
    """)
    assert len(findings) == 1


def test_class_attribute_changed_by_a_method_is_not_constant(scan):
    findings = scan("""
        class Repo:
            table = "users"
            def __init__(self, table):
                self.table = table
            def all(self, cur):
                cur.execute(f"SELECT * FROM {self.table}")
    """)
    assert len(findings) == 1


def test_user_input_raises_confidence_and_is_named(scan):
    (finding,) = scan("""
        from flask import request
        def view(cur):
            uid = request.args.get("id")
            query = "SELECT * FROM users WHERE id = " + uid
            cur.execute(query)
    """)
    assert finding.confidence is Confidence.HIGH
    assert "`uid` (from `request.args`)" in finding.message
    assert (finding.line, finding.related_line) == (6, 5)


def test_unknown_origin_is_medium_confidence(scan):
    (finding,) = scan('def f(cur, uid):\n    cur.execute(f"SELECT * FROM t WHERE id = {uid}")')
    assert finding.confidence is Confidence.MEDIUM


def test_route_parameters_are_user_input(scan):
    (finding,) = scan("""
        @app.route("/users/<name>")
        def user(name):
            db.execute(f"SELECT * FROM users WHERE name = '{name}'")
    """)
    assert finding.confidence is Confidence.HIGH


def test_flask_int_converter_is_safe(scan):
    assert not scan("""
        @app.route("/users/<int:uid>")
        def user(uid):
            db.execute(f"SELECT * FROM users WHERE id = {uid}")
    """)


def test_int_annotation_is_enforced_by_fastapi_only(scan):
    code = """
        {imports}
        @app.get("/users")
        def user(uid: int):
            db.execute(f"SELECT * FROM users WHERE id = {{uid}}")
    """
    assert not scan(code.format(imports="from fastapi import FastAPI"))
    assert scan(code.format(imports="from flask import Flask"))
