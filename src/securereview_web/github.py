"""Talking to GitHub as our GitHub App."""

from __future__ import annotations

import base64
import hashlib
import logging
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, urlencode

import httpx
import jwt

from .config import Settings
from .sources import SourceError

logger = logging.getLogger(__name__)

API = "https://api.github.com"
HEADERS = {
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2026-03-10",
    "User-Agent": "SecureReview",
}
PAGE_SIZE = 100
MAX_PAGES = 30  # GitHub lists at most 3,000 files of a pull request
UNREACHABLE = "GitHub cannot be reached. Try again later."
RETRY_AFTER = (1, 3)  # seconds to wait before the second and the third try


class GitHubError(SourceError):
    """GitHub cannot be reached or refused a request. The message is shown to the person."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class GitHubApp:
    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None):
        self.site_url = settings.public_url
        self.slug = settings.github_app_slug
        self.install_url = f"https://github.com/apps/{quote(self.slug)}/installations/new"
        self._client_id = settings.github_client_id
        self._client_secret = settings.github_client_secret.get_secret_value()
        self._private_key = settings.github_private_key.get_secret_value()
        self._callback_url = f"{settings.public_url}/api/auth/callback"
        self._client = httpx.Client(headers=HEADERS, timeout=20, transport=transport)

    # ---------------------------------------------------------------- login

    def login_url(self, state: str, verifier: str) -> str:
        """Where to send someone who wants to sign in."""
        digest = hashlib.sha256(verifier.encode()).digest()
        query = {
            "client_id": self._client_id,
            "redirect_uri": self._callback_url,
            "state": state,
            "code_challenge": base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
            "code_challenge_method": "S256",
        }
        return f"https://github.com/login/oauth/authorize?{urlencode(query)}"

    def account(self, code: str, verifier: str) -> dict[str, Any]:
        """The account of the person who came back from `login_url` with this code.

        The access token is only used for this one question and is not kept.
        """
        answer = self.request(
            "POST",
            "https://github.com/login/oauth/access_token",
            headers={"Accept": "application/json"},
            data={
                "client_id": self._client_id,
                "client_secret": self._client_secret,
                "code": code,
                "redirect_uri": self._callback_url,
                "code_verifier": verifier,
            },
        ).json()
        if "access_token" not in answer:  # GitHub reports a wrong code with status 200
            raise GitHubError("GitHub did not accept the login.")
        return self.request("GET", "/user", token=answer["access_token"]).json()

    # ---------------------------------------------------------------- pull requests

    def repository(self, installation_id: int, full_name: str) -> Repository:
        """Access to one repository, with only the permissions a review needs."""
        answer = self.request(
            "POST",
            f"/app/installations/{installation_id}/access_tokens",
            token=self.app_token(),
            json={
                "repositories": [full_name.partition("/")[2]],
                "permissions": {"contents": "read", "pull_requests": "write", "checks": "write"},
            },
        ).json()
        return Repository(self, full_name, answer["token"])

    def app_token(self) -> str:
        """Proves to GitHub that we are the app. Signed with the private key."""
        now = int(time.time())
        # One minute early, in case our clock is ahead. Ten minutes is the longest allowed.
        claims = {"iat": now - 60, "exp": now + 9 * 60, "iss": self._client_id}
        return jwt.encode(claims, self._private_key, algorithm="RS256")

    def resend_missed_events(self) -> None:
        """Ask GitHub to repeat events that did not reach us, because we were not running.

        GitHub does not try again by itself. Free hosting services stop a site that nobody uses
        and take a while to start it again, which is longer than GitHub waits for an answer.
        """
        token = self.app_token()
        deliveries = self.request("GET", "/app/hook/deliveries?per_page=100", token=token).json()
        received = {d["guid"] for d in deliveries if 200 <= d["status_code"] < 400}
        oldest = datetime.now(UTC) - timedelta(days=1)
        missed = {
            d["guid"]: d["id"]
            for d in deliveries
            if d["event"] == "pull_request"
            and d["guid"] not in received
            and datetime.fromisoformat(d["delivered_at"]) > oldest
        }
        for delivery_id in missed.values():
            self.request("POST", f"/app/hook/deliveries/{delivery_id}/attempts", token=token)
        if missed:
            logger.info("Asked GitHub to send %s missed events again", len(missed))

    # ---------------------------------------------------------------- requests

    def request(
        self, method: str, url: str, *, token: str = "", stream: bool = False, **options: Any
    ) -> httpx.Response:
        if url.startswith("/"):
            url = API + url
        headers = options.pop("headers", {})
        if token:
            headers = {**headers, "Authorization": f"Bearer {token}"}
        # Only reading is tried again. Repeating a write could post a review twice.
        for wait in (*RETRY_AFTER, None) if method == "GET" else (None,):
            try:
                request = self._client.build_request(method, url, headers=headers, **options)
                response = self._client.send(request, stream=stream)
            except httpx.HTTPError as error:
                problem = GitHubError(UNREACHABLE)
                problem.__cause__ = error
            else:
                if response.is_success:
                    return response
                response.close()
                problem = GitHubError(_explain(response), response.status_code)
                if response.status_code < 500:
                    raise problem
            if wait is None:
                raise problem
            time.sleep(wait)
        raise AssertionError("unreachable")


def _explain(response: httpx.Response) -> str:
    status = response.status_code
    if status in {403, 429} and response.headers.get("x-ratelimit-remaining") == "0":
        return "GitHub's limit on the number of requests was reached. Try again in an hour."
    if status in {401, 403, 404}:
        return f"GitHub refused access (error {status}). Check that the app is still installed."
    return f"GitHub answered with error {status}. Try again later."


class Repository:
    """One repository on GitHub that has the app installed."""

    def __init__(self, app: GitHubApp, full_name: str, token: str):
        self.bot_name = f"{app.slug}[bot]"
        self._app = app
        self._path = f"/repos/{full_name}"
        self._token = token

    def get(self, path: str) -> Any:
        return self._app.request("GET", self._path + path, token=self._token).json()

    def post(self, path: str, body: dict[str, Any]) -> Any:
        return self._app.request("POST", self._path + path, token=self._token, json=body).json()

    def pages(self, path: str) -> Iterator[dict[str, Any]]:
        """All items of a list that GitHub splits into pages."""
        for page in range(1, MAX_PAGES + 1):
            items = self.get(f"{path}?per_page={PAGE_SIZE}&page={page}")
            yield from items
            if len(items) < PAGE_SIZE:
                return

    def file(self, sha: str, max_bytes: int) -> bytes:
        """The content of a file, by the hash that Git gave it. Reading stops after `max_bytes`."""
        response = self._app.request(
            "GET",
            f"{self._path}/git/blobs/{sha}",
            token=self._token,
            headers={"Accept": "application/vnd.github.raw+json"},
            stream=True,
        )
        content = bytearray()
        try:
            for chunk in response.iter_bytes():
                content += chunk
                if len(content) > max_bytes:
                    break
        except httpx.HTTPError as error:
            raise GitHubError(UNREACHABLE) from error
        finally:
            response.close()
        return bytes(content[:max_bytes])
