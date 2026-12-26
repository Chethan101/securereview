import time

import pytest

from securereview import scan_path, scan_source

BAD = "import os\nos.system('ls ' + path)"


def test_syntax_error_is_reported_not_raised():
    result = scan_source("def broken(:\n", "bad.py")
    assert result.findings == []
    assert result.files_scanned == 0
    assert result.errors[0].path == "bad.py"
    assert "line 1" in result.errors[0].message


@pytest.mark.parametrize("source", ["x = 1\0", "x = " + "(" * 500 + ")" * 500])
def test_unparseable_source_is_reported(source):
    assert scan_source(source).errors


def test_very_deep_expression_is_reported_not_raised():
    result = scan_source("x = " + " + ".join(["a"] * 5000))
    assert result.errors or not result.findings


def test_empty_source():
    result = scan_source("")
    assert (result.findings, result.errors) == ([], [])


@pytest.mark.parametrize(
    ("comment", "count"),
    [
        ("# securereview: ignore", 0),
        ("# securereview: ignore[SR002]", 0),
        ("# securereview: ignore[SR001, sr002]", 0),
        ("# securereview: ignore[SR001]", 1),
        ("# ignore", 1),
    ],
)
def test_suppression_comment(scan, comment, count):
    assert len(scan(f"{BAD}  {comment}")) == count


def test_suppression_text_inside_a_string_does_not_count(scan):
    assert len(scan("import os\nos.system('# securereview: ignore' + path)")) == 1


def test_position_and_snippet(scan):
    (finding,) = scan("import os\ndef f(path):\n    os.system(\n        'ls ' + path\n    )")
    assert (finding.line, finding.column, finding.end_line) == (3, 5, 5)
    assert finding.snippet == "os.system(\n    'ls ' + path\n)"


def test_form_feed_does_not_shift_lines(scan):
    (finding,) = scan("x = 1\n\f\n" + BAD)
    assert finding.line == 4
    assert finding.snippet.startswith("os.system")


def test_nested_loops_stay_fast():
    code = "s = ''\n"
    for depth in range(15):
        code += "    " * depth + f"for i{depth} in x:\n"
    code += "    " * 15 + "s = s + s + i0\n"
    start = time.perf_counter()
    assert not scan_source(code).errors
    assert time.perf_counter() - start < 2


@pytest.mark.parametrize(
    "block",
    [
        "try:\n    {}\nexcept ValueError:\n    pass",
        "try:\n    pass\nexcept ValueError:\n    {}",
        "try:\n    pass\nfinally:\n    {}",
        "with open(p) as f:\n    {}",
        "while True:\n    {}",
        "match x:\n    case [a, *rest]:\n        {}",
        "async def f():\n    async with a as b:\n        {}",
        "class A:\n    def f(self):\n        def g():\n            {}",
        "run = lambda path: {}",
        "[{} for path in paths]",
        "if a:\n    pass\nelse:\n    {}",
    ],
)
def test_every_kind_of_block_is_searched(scan, block):
    code = "import os\n" + block.format("os.system('ls ' + path)")
    assert [f.rule_id for f in scan(code)] == ["SR002"]


def test_directory_scan_skips_dependencies(tmp_path):
    for name in ("app.py", "pkg/mod.py", ".venv/lib.py", "node_modules/x.py", "notes.txt"):
        file = tmp_path / name
        file.parent.mkdir(exist_ok=True)
        file.write_text(BAD)
    result = scan_path(tmp_path)
    assert result.files_scanned == 2
    assert {f.path.rsplit("/", 1)[-1] for f in result.findings} == {"app.py", "mod.py"}


def test_bad_files_do_not_stop_the_scan(tmp_path):
    (tmp_path / "a.py").write_bytes(b"x = '\xff\xfe'")
    (tmp_path / "b.py").write_text(BAD)
    (tmp_path / "c.py").write_bytes(b"#" * 1_000_001)
    result = scan_path(tmp_path)
    assert len(result.findings) == 1
    assert len(result.errors) == 2


def test_declared_encoding_is_used(tmp_path):
    file = tmp_path / "latin.py"
    file.write_bytes(b"# -*- coding: latin-1 -*-\nname = '\xe9'\n")
    assert not scan_path(file).errors


def test_scanned_code_is_not_run(tmp_path):
    marker = tmp_path / "ran"
    file = tmp_path / "evil.py"
    file.write_text(f"open({str(marker)!r}, 'w').close()")
    scan_path(file)
    assert not marker.exists()
