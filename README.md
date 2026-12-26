# SecureReview

A security scanner for Python code. It finds vulnerable lines, explains why each one is a risk and
suggests a fix. Findings are mapped to the OWASP Top 10:2025.

- **Live site:** https://securereview-fdxe.onrender.com (free hosting, so the first visit can take a
  minute)
- **Example:** [a pull request that it reviewed](https://github.com/Chethan101/securereview-demo/pull/1)

There are three ways to use it:

- **Pull requests:** a GitHub App comments on risky lines that a pull request adds or changes.
- **Web app:** paste code, upload a project or scan a public GitHub repository. This works without a
  login. With one, reports are saved and show how the results change over time.
- **Command line:** scan a folder, for example before a commit.

## What it finds

| Rule | Problem | OWASP Top 10:2025 | CWE |
|---|---|---|---|
| SR001 | SQL injection | A05 Injection | CWE-89 |
| SR002 | Command injection | A05 Injection | CWE-78 |
| SR003 | Hardcoded secrets | A07 Authentication Failures | CWE-798 |
| SR004 | Weak cryptography | A04 Cryptographic Failures | CWE-327 |
| SR005 | Unsafe deserialization | A08 Software or Data Integrity Failures | CWE-502 |

Hardcoded secrets include default values, such as `os.getenv("SECRET_KEY", "dev-secret")`. If the
variable is missing on the server, the app would run with a key that anyone can read in the code.

Findings in test code (`tests` folders, `test_*.py`, `conftest.py`) are listed separately and do not
count, because they are usually harmless. Keys of services such as AWS or GitHub always count.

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

Without further settings there is no login, and only your own computer can open the site.

To work on the frontend, keep `securereview-web` running and start `npm run dev` in `frontend`.

### Settings

Set these in the environment or in a `.env` file (see `.env.example`):

| Setting | Purpose |
|---|---|
| `PUBLIC_URL` | The address of the site, `http://localhost:8000` by default |
| `DATABASE_URL` | Use PostgreSQL, for example `postgresql://user:password@localhost/securereview` |
| `REDIS_URL` | Hand scans to Celery workers, for example `redis://localhost:6379/0` |
| `GITHUB_...` | The GitHub App, written by `securereview-web setup-github` |
| `MAX_UPLOAD_MB` | The largest upload, 20 by default. Without a login it is 5 |
| `CLIENT_IP_HEADER` | Behind a proxy, the header with the address of the visitor (see below) |

By default, scans run inside the web server. With `REDIS_URL` set, also start at least one worker
(on Windows, add `--pool=solo`):

```powershell
celery -A securereview_web.worker worker
```

## Put it online

The site needs a host that runs a `Dockerfile`, and a PostgreSQL database. These steps use
[Render](https://render.com) and [Neon](https://neon.com), which both have a free plan.

1. Push this repository to GitHub.
2. On Neon, create a project and copy its connection string, with connection pooling turned off.
3. On Render, create a web service from the repository. Choose the language Docker and the free
   plan, set the health check path to `/api/health`, and add the connection string as
   `DATABASE_URL`. Also set `CLIENT_IP_HEADER` to `CF-Connecting-IP`, so that the limit for scans
   without a login counts each visitor and not all of them together. The first deployment does not
   finish, because the site refuses all visitors until it has the GitHub settings. You can cancel it.
4. On your computer, create the GitHub App with the address that Render shows:

   ```powershell
   securereview-web setup-github --url https://your-site.onrender.com
   ```

5. In the environment settings on Render, import the file `.env.production` that this wrote, and
   deploy again. Keep that file secret. Git ignores it.
6. Open the site, sign in and press "Choose repositories".

Render's free plan stops a site after 15 minutes without visitors, and starting it again takes
about a minute. GitHub does not wait that long, so SecureReview asks for missed events when it
starts.

To try pull requests before the site is online, create a channel on [smee.io](https://smee.io),
run `securereview-web setup-github --url http://localhost:8000 --webhook-url <channel>`, and
forward the events with
`npx smee-client --url <channel> --port 8000 --path /api/github/webhook`.

## Command line

```powershell
securereview scan examples\vulnerable_app.py    # 5 issues
securereview scan examples\fixed_app.py         # the same app, fixed: no issues
securereview scan . --format json --min-confidence medium
```

The exit code is 0 if nothing was found, 1 if there are findings and 2 if a file could not be
scanned. Findings in test code do not change it. `--fail-on high` also ignores lower severities.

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

For visitors without a login, `guests.py` scans the code at once and answers with the report. Neither
the code nor the report is stored. Smaller projects are allowed, and only a few scans each minute.

A pull request takes this way:

1. GitHub sends an event to `webhooks.py`, which checks the signature and queues a scan.
2. `reviews.py` gets the changed files and scans each of them completely, because a problem can
   depend on lines further up. It then keeps only the problems that touch a changed line.
3. It comments on those lines, unless it did so for an earlier commit, and sets a check: failed for
   high severity, neutral for the rest. Problems in test code are only listed in the check.

Security of the site itself:

- `auth.py` signs people in with GitHub (OAuth with state and PKCE). The access token is used once
  to ask who they are and is not stored. The database only has a hash of each session cookie.
- Every query is limited to the owner's projects. Results of a pull request belong to the owner of
  the repository, not to the person who opened it.
- For each review, the app asks GitHub for a token that only works for that one repository.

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
- Only public repositories can be scanned as a whole. Pull requests also work in private ones.
- For repositories of an organization, results are only shown on GitHub, not on the site.

## Tests

```powershell
pytest
ruff check .
cd frontend; npm test; npm run lint
```

The web tests use SQLite and a stand-in for GitHub (`tests/web/fake_github.py`). To run them on
PostgreSQL, set `TEST_DATABASE_URL` to an empty database. The test with a real Celery worker needs
`TEST_REDIS_URL`. On GitHub, `.github/workflows/tests.yml` runs all of them and builds the image.
