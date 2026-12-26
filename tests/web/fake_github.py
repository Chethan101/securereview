"""A stand-in for GitHub that follows its documentation, so tests need no internet or account."""

import base64
import hashlib
import json
import re
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from securereview_web.reviews import read_patch

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PRIVATE_KEY = KEY.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.TraditionalOpenSSL,
    serialization.NoEncryption(),
).decode()
WEBHOOK_SECRET = "webhook-secret"
ALICE = {"id": 101, "login": "alice", "type": "User", "avatar_url": "https://a.example/1"}
BOB = {"id": 102, "login": "bob", "type": "User", "avatar_url": "https://a.example/2"}
ACME = {"id": 103, "login": "acme", "type": "Organization", "avatar_url": ""}


def added_patch(code: str) -> str:
    lines = code.splitlines()
    return "\n".join([f"@@ -0,0 +1,{len(lines)} @@", *("+" + line for line in lines)])


class FakeGitHub:
    def __init__(self):
        self.signing_in = ALICE
        self.challenge = ""
        self.head = "a" * 40
        self.files = []
        self.blobs = {}
        self.comments = []
        self.reviews = []
        self.checks = []
        self.deliveries = []
        self.redelivered = []
        self.requests = []
        self.broken = {}  # path ending -> status to answer with

    def change(self, path, code, *, status="modified", patch=None, **more):
        """Put a file into the pull request. By default every line of it is new."""
        content = code if isinstance(code, bytes) else code.encode()
        sha = hashlib.sha1(content).hexdigest()
        self.blobs[sha] = content
        file = {"filename": path, "status": status, "sha": sha, "changes": 1, **more}
        if patch != "":
            file["patch"] = patch or added_patch(code)
        self.files = [f for f in self.files if f["filename"] != path] + [file]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.requests.append((request.method, path))
        for ending, status in self.broken.items():
            if path.endswith(ending):
                return httpx.Response(status, json={"message": "broken"})
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        if request.url.host == "github.com":
            return self._exchange_code(request)
        assert request.url.host == "api.github.com"
        assert request.headers["x-github-api-version"] == "2026-03-10"
        if path == "/user":
            assert token == "ghu_test"
            return httpx.Response(200, json=self.signing_in)
        if path.startswith("/app/"):
            return self._as_app(request, token)
        if token != "ghs_test":
            return httpx.Response(401)
        return self._in_repository(request, re.sub(r"^/repos/[^/]+/[^/]+", "", path))

    def visit(self, login_url: str) -> dict:
        """What GitHub sends back when someone accepts the login."""
        query = {k: v[0] for k, v in parse_qs(urlsplit(login_url).query).items()}
        assert query["client_id"] == "client-id" and query["code_challenge_method"] == "S256"
        self.challenge = query["code_challenge"]
        return {"code": "good-code", "state": query["state"]}

    def _exchange_code(self, request):
        assert request.url.path == "/login/oauth/access_token"
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        digest = hashlib.sha256(form["code_verifier"].encode()).digest()
        proof = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        if (form["code"], form["client_secret"], proof) != (
            "good-code",
            "client-secret",
            self.challenge,
        ):
            return httpx.Response(200, json={"error": "bad_verification_code"})
        return httpx.Response(200, json={"access_token": "ghu_test", "token_type": "bearer"})

    def _as_app(self, request, token):
        claims = jwt.decode(token, KEY.public_key(), algorithms=["RS256"])
        assert claims["iss"] == "client-id" and claims["exp"] - claims["iat"] <= 660
        path = request.url.path
        if path == "/app/hook/deliveries":
            return httpx.Response(200, json=self.deliveries)
        if match := re.fullmatch(r"/app/hook/deliveries/(\d+)/attempts", path):
            self.redelivered.append(int(match[1]))
            return httpx.Response(202, json={})
        assert path == "/app/installations/7/access_tokens"
        self.token_request = json.loads(request.content)
        return httpx.Response(201, json={"token": "ghs_test"})

    def _in_repository(self, request, path):
        if request.method == "GET":
            if path == "/pulls/12":
                return httpx.Response(200, json={"head": {"sha": self.head}})
            if match := re.fullmatch(r"/git/blobs/(\w+)", path):
                assert request.headers["accept"] == "application/vnd.github.raw+json"
                return httpx.Response(200, content=self.blobs[match[1]])
            items = {"/pulls/12/files": self.files, "/pulls/12/comments": self.comments}[path]
            size, page = (int(request.url.params[name]) for name in ("per_page", "page"))
            return httpx.Response(200, json=items[(page - 1) * size : page * size])
        body = json.loads(request.content)
        if path == "/check-runs":
            self.checks.append(body)
            return httpx.Response(201, json={"id": 1})
        assert path == "/pulls/12/reviews"
        for comment in body["comments"]:
            file = next(f for f in self.files if f["filename"] == comment["path"])
            if comment["line"] not in read_patch(file["patch"]).shown:
                return httpx.Response(422, json={"message": "Line could not be resolved"})
            user = {"login": "securereview-test[bot]"}
            self.comments.append({"body": comment["body"], "user": user})
        self.reviews.append(body)
        return httpx.Response(200, json={"id": 1})
