import json
from pathlib import Path

import pytest

from securereview.cli import main

EXAMPLES = Path(__file__).parent.parent / "examples"


def test_vulnerable_example_shows_every_rule(capsys):
    assert main(["scan", str(EXAMPLES / "vulnerable_app.py"), "--format", "json"]) == 1
    report = json.loads(capsys.readouterr().out)
    rules = sorted(finding["rule_id"] for finding in report["findings"])
    assert rules == ["SR001", "SR002", "SR003", "SR004", "SR005"]
    assert report["findings"][0]["severity"] == "high"


def test_fixed_example_is_clean(capsys):
    assert main(["scan", str(EXAMPLES / "fixed_app.py")]) == 0
    assert "No issues found in 1 file" in capsys.readouterr().out


def test_text_report(capsys):
    main(["scan", str(EXAMPLES / "vulnerable_app.py")])
    output = capsys.readouterr().out
    assert "vulnerable_app.py:18:16" in output
    assert "HIGH SQL injection [SR001]" in output
    assert "The string is built on line 17." in output


@pytest.mark.parametrize(
    ("options", "code"),
    [
        ([], 1),
        (["--fail-on", "high"], 0),
        (["--fail-on", "never"], 0),
        (["--min-severity", "high"], 0),
        (["--min-confidence", "high"], 0),
    ],
)
def test_thresholds(tmp_path, options, code):
    file = tmp_path / "a.py"
    file.write_text("import hashlib\nhashlib.md5(data)")  # medium severity and confidence
    assert main(["scan", str(file), *options]) == code


def test_missing_path(capsys):
    assert main(["scan", "does-not-exist"]) == 2
    assert "does-not-exist" in capsys.readouterr().err


def test_unscannable_file_is_not_a_pass(tmp_path, capsys):
    file = tmp_path / "bad.py"
    file.write_text("def (")
    assert main(["scan", str(file)]) == 2
    assert "Not scanned" in capsys.readouterr().out


def test_problems_in_tests_are_listed_but_do_not_count(tmp_path, capsys):
    (tmp_path / "test_login.py").write_text("password = 'hunter2'")
    (tmp_path / "app.py").write_text("print(1)")
    assert main(["scan", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "In test code, which is usually harmless:" in output
    assert "test_login.py:1  Hardcoded secret [SR003]" in output
    assert "No issues found in 2 files, 2 lines. 1 more in test code." in output
