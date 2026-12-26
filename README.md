# SecureReview

A security scanner for Python code. It finds vulnerable lines, explains why each one is a risk and
suggests a fix. Findings are mapped to the OWASP Top 10:2025.

This is the core of a planned GitHub app that reviews pull requests.

## What it finds

| Rule | Problem | OWASP Top 10:2025 | CWE |
|---|---|---|---|
| SR001 | SQL injection | A05 Injection | CWE-89 |
| SR002 | Command injection | A05 Injection | CWE-78 |
| SR003 | Hardcoded secrets | A07 Authentication Failures | CWE-798 |
| SR004 | Weak cryptography | A04 Cryptographic Failures | CWE-327 |
| SR005 | Unsafe deserialization | A08 Software or Data Integrity Failures | CWE-502 |

## Setup

Needs Python 3.11 or newer. In PowerShell:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Use

```powershell
securereview scan examples\vulnerable_app.py    # 5 issues
securereview scan examples\fixed_app.py         # the same app, fixed: no issues
securereview scan . --format json --min-confidence medium
```

The exit code is 0 if nothing was found, 1 if there are findings and 2 if a file could not be
scanned. `--fail-on high` ignores lower severities when setting the exit code.

To accept a finding, add a comment to its line: `# securereview: ignore[SR004]`.

## How it works

1. `engine.py` finds the files and parses each into a syntax tree. Scanned code is never run.
2. `flow.py` walks the tree in execution order and tracks what each variable holds: fixed text, an
   unknown value or user input.
3. Each file in `rules/` checks for one kind of problem, using what is known about the values.
4. `reporters.py` prints the result as text or JSON. Secrets are masked in the output.

Tracking values is what separates these two, which look alike to a text search:

```python
cursor.execute(f"SELECT * FROM {TABLE}")                      # TABLE = "users": safe
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")   # reported
```

Confidence is high when the value comes from user input, such as `request.args`, `input()` or a
route parameter.

## Limits

- Each function is analysed on its own. A query built in one function and run in another is missed.
- Files are parsed with the Python version that runs the scanner, so newer syntax is reported as
  "not scanned".
- It is a rule-based scanner. No machine learning is involved yet.

## Tests

```powershell
pytest
ruff check .
```
