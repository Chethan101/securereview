"""`securereview-web setup-github`: registers a GitHub App for this site.

GitHub fills in its form from the settings below, so the person only has to press a button.
Then it hands us the keys, which are written to a file: .env for a site on this computer, and
.env.production for one that is online.
"""

from __future__ import annotations

import html
import json
import secrets
import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

import httpx

from .config import LOCAL_HOSTS, site_address
from .github import API, HEADERS

PAGE = """<!doctype html><meta charset="utf-8"><title>SecureReview</title>
<body style="font: 1.1rem/1.6 system-ui; max-width: 36rem; margin: 4rem auto; padding: 0 1rem">
<h1>{title}</h1>{content}"""


class SetupError(Exception):
    pass


def setup_github(
    site: str,
    webhook_url: str | None = None,
    *,
    folder: Path = Path(),
    open_page: Callable[[str], Any] = webbrowser.open,
    transport: httpx.BaseTransport | None = None,
) -> Path:
    """Register the app and return the file with its keys."""
    try:
        site = site_address(site)
    except ValueError as error:
        raise SetupError(str(error)) from None
    is_local = urlsplit(site).hostname in LOCAL_HOSTS
    file = folder / (".env" if is_local else ".env.production")
    existing = file.read_text(encoding="utf-8") if file.exists() else ""
    if any(line.startswith("GITHUB_") for line in existing.splitlines()):
        raise SetupError(f"{file} already has the keys of a GitHub App. Remove them first.")
    if webhook_url is None and not is_local:
        webhook_url = f"{site}/api/github/webhook"

    code = _ask_person(_manifest(site, webhook_url), open_page)
    with httpx.Client(headers=HEADERS, timeout=30, transport=transport) as client:
        response = client.post(f"{API}/app-manifests/{quote(code, safe='')}/conversions")
    if response.status_code != 201:
        raise SetupError(f"GitHub answered with error {response.status_code}. Please try again.")
    app = response.json()
    values = {
        "PUBLIC_URL": site,
        "GITHUB_APP_SLUG": app["slug"],
        "GITHUB_CLIENT_ID": app["client_id"],
        "GITHUB_CLIENT_SECRET": app["client_secret"],
        # GitHub only makes one if it can send events.
        "GITHUB_WEBHOOK_SECRET": app.get("webhook_secret") or secrets.token_urlsafe(32),
        "GITHUB_PRIVATE_KEY": f'"{app["pem"].strip()}"',  # several lines, hence the quotes
    }
    if existing and not existing.endswith("\n"):
        existing += "\n"
    file.touch(mode=0o600)
    lines = "".join(f"{name}={value}\n" for name, value in values.items())
    file.write_text(existing + lines, encoding="utf-8", newline="\n")
    return file


def _manifest(site: str, webhook_url: str | None) -> dict[str, Any]:
    return {
        # Names are unique on all of GitHub. The form lets people choose another one.
        "name": f"SecureReview-{secrets.token_hex(3)}",
        "description": "Checks the Python code in pull requests for security problems.",
        "url": site,
        "callback_urls": [f"{site}/api/auth/callback"],
        "setup_url": site,
        "public": True,
        # Without events, GitHub still wants an address here.
        "hook_attributes": {
            "url": webhook_url or "https://example.com",
            "active": webhook_url is not None,
        },
        "default_events": ["pull_request"],
        "default_permissions": {
            "metadata": "read",
            "contents": "read",
            "pull_requests": "write",
            "checks": "write",
        },
    }


def _ask_person(manifest: dict[str, Any], open_page: Callable[[str], Any]) -> str:
    """Send the person to GitHub's form and wait for the code that GitHub sends back.

    GitHub only takes the settings from a form on a web page, so this serves one for a moment.
    """
    state = secrets.token_urlsafe(32)
    codes: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            url = urlsplit(self.path)
            query = {name: values[0] for name, values in parse_qs(url.query).items()}
            if url.path == "/":
                text = html.escape(json.dumps(manifest))
                action = f"https://github.com/settings/apps/new?state={state}"
                self._answer(
                    200,
                    "Connect SecureReview to GitHub",
                    "<p>GitHub shows a form with a name for your app. You can change it. "
                    "Then press the green button.</p>"
                    f'<form method="post" action="{action}">'
                    f'<input type="hidden" name="manifest" value="{text}">'
                    '<button style="font: inherit; padding: .5rem 1rem">Go to GitHub</button>'
                    "</form>",
                )
            elif url.path == "/created" and query.get("state") == state and "code" in query:
                codes.append(query["code"])
                self._answer(200, "Done", "<p>You can close this page.</p>")
            else:
                self._answer(404, "Not found", "")

        def _answer(self, status: int, title: str, content: str) -> None:
            body = PAGE.format(title=title, content=content).encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: object) -> None:
            pass  # the address contains the code

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        address = f"http://localhost:{server.server_port}"
        manifest["redirect_url"] = f"{address}/created"
        print(f"Continue in your browser. If no page opens, go to {address}")
        open_page(address)
        while not codes:
            server.handle_request()
    return codes[0]
