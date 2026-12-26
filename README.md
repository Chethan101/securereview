# SecureReview

A security scanner for Python code. It finds vulnerable lines, explains why each one is a risk and
suggests a fix. Findings are mapped to the OWASP Top 10:2025.

It has a command line tool and a web app, where you can paste code, upload a project or scan a
public GitHub repository, and follow how the results change over time. A GitHub app that reviews
pull requests is planned.

## What it finds

| Rule | Problem | OWASP Top 10:2025 | CWE |
|---|---|---|---|
| SR001 | SQL injection | A05 Injection | CWE-89 |
| SR002 | Command injection | A05 Injection | CWE-78 |
| SR003 | Hardcoded secrets | A07 Authentication Failures | CWE-798 |
| SR004 | Weak cryptography | A04 Cryptographic Failures | CWE-327 |
| SR005 | Unsafe deserialization | A08 Software or Data Integrity Failures | CWE-502 |

## Setup

Needs Python 3.11 or newer, and Node.js 20.19 or newer for the web app. In PowerShell:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[web,dev]"

cd frontend
npm install
npm run build
cd ..
```

## Web app

```powershell
securereview-web
```

Open http://localhost:8000. Results are kept in `securereview.db` in the current folder.

There is no login yet, so anyone who can open the site can see and delete every scan. By default
it only accepts connections from your own computer.

To work on the frontend, keep `securereview-web` running and start `npm run dev` in `frontend`.

### PostgreSQL and Celery

By default the app uses SQLite and runs scans inside the web server. For a real deployment, set
these in the environment or in a `.env` file (see `.env.example`):

| Setting | Purpose |
|---|---|
| `DATABASE_URL` | Use PostgreSQL, for example `postgresql://user:password@localhost/securereview` |
| `REDIS_URL` | Hand scans to Celery workers, for example `redis://localhost:6379/0` |
| `ALLOWED_HOSTS` | The host names of the site, separated by commas |
| `MAX_UPLOAD_MB` | The largest upload, 20 by default |

With `REDIS_URL` set, also start at least one worker (on Windows, add `--pool=solo`):

```powershell
celery -A securereview_web.worker worker
```

## Command line

```powershell
securereview scan examples\vulnerable_app.py    # 5 issues
securereview scan examples\fixed_app.py         # the same app, fixed: no issues
securereview scan . --format json --min-confidence medium
```

The exit code is 0 if nothing was found, 1 if there are findings and 2 if a file could not be
scanned. `--fail-on high` ignores lower severities when setting the exit code.

To accept a finding, add a comment to its line: `# securereview: ignore[SR004]`.

## How it works

The scanner, in `src/securereview`:

1. `engine.py` finds the files and parses each into a syntax tree. Scanned code is never run.
2. `flow.py` walks the tree in execution order and tracks what each variable holds: fixed text, an
   unknown value or user input.
3. Each file in `rules/` checks for one kind of problem, using what is known about the values.
4. `reporters.py` prints the result as text or JSON. Secrets are masked in the output.

The web app, in `src/securereview_web` and `frontend`:

1. `routes.py` stores the submitted code and a scan with the status "queued", then answers at once.
2. `jobs.py` runs the scan in the background, stores the findings and deletes the code.
3. The React page asks for the scan every second until it is finished.
4. `sources.py` reads uploads and repositories. Archives are never unpacked to disk, and their size
   and number of files are limited.

Tracking values is what separates these two, which look alike to a text search:

```python
cursor.execute(f"SELECT * FROM {TABLE}")  # TABLE = "users": safe
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")  # reported
```

Confidence is high when the value comes from user input, such as `request.args`, `input()` or a
route parameter.

## Limits

- Each function is analysed on its own. A query built in one function and run in another is missed.
- Only Python code is scanned.
- Files are parsed with the Python version that runs the scanner, so newer syntax is reported as
  "not scanned".
- It is a rule-based scanner. No machine learning is involved yet.

## Tests

```powershell
pytest
ruff check .
cd frontend; npm test; npm run lint
```

The web tests use SQLite. To run them on PostgreSQL, set `TEST_DATABASE_URL` to an empty database.
