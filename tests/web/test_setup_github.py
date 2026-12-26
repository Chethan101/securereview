import json
from html.parser import HTMLParser
from threading import Thread
from urllib.request import urlopen

import httpx
import pytest

from fake_github import PRIVATE_KEY
from securereview_web.__main__ import main
from securereview_web.config import Settings
from securereview_web.setup_github import SetupError, setup_github


class Form(HTMLParser):
    def handle_starttag(self, tag, attributes):
        attributes = dict(attributes)
        if tag == "form":
            self.action = attributes["action"]
        if tag == "input":
            self.manifest = json.loads(attributes["value"])


class Person:
    """Goes through the pages in a browser, like the instructions say."""

    def open(self, address):
        self.thread = Thread(target=self._visit, args=(address,))
        self.thread.start()

    def _visit(self, address):
        self.form = Form()
        self.form.feed(urlopen(address).read().decode())
        action, _, state = self.form.action.partition("?state=")
        assert action == "https://github.com/settings/apps/new"
        for query in ("code=stolen&state=wrong", f"code=the-code&state={state}"):
            try:
                urlopen(f"{self.form.manifest['redirect_url']}?{query}")
            except OSError:
                assert "wrong" in query


@pytest.fixture
def register(tmp_path):
    def answer(request):
        assert (request.method, request.url.path) == ("POST", "/app-manifests/the-code/conversions")
        app = {"slug": "my-app", "client_id": "Iv1", "client_secret": "s3", "pem": PRIVATE_KEY}
        return httpx.Response(201, json=app | {"webhook_secret": None})

    def register(*args):
        person = Person()
        transport = httpx.MockTransport(answer)
        file = setup_github(*args, folder=tmp_path, open_page=person.open, transport=transport)
        person.thread.join()
        return file, person.form.manifest

    return register


def test_a_site_that_is_online(register):
    file, manifest = register("https://example.com/")
    assert file.name == ".env.production"
    assert manifest["hook_attributes"] == {
        "url": "https://example.com/api/github/webhook",
        "active": True,
    }
    assert manifest["callback_urls"] == ["https://example.com/api/auth/callback"]
    settings = Settings(_env_file=file)
    assert settings.github_enabled and settings.is_https
    assert (settings.github_app_slug, settings.github_client_id) == ("my-app", "Iv1")
    assert settings.github_private_key.get_secret_value() == PRIVATE_KEY.strip()
    assert len(settings.github_webhook_secret.get_secret_value()) > 30


def test_a_site_on_this_computer_keeps_its_settings(register, tmp_path):
    (tmp_path / ".env").write_text("MAX_UPLOAD_MB=5")
    file, manifest = register("http://localhost:8000")
    assert manifest["hook_attributes"]["active"] is False
    settings = Settings(_env_file=file)
    assert (settings.max_upload_mb, settings.github_app_slug) == (5, "my-app")
    with pytest.raises(SetupError, match="already has the keys"):
        register("http://localhost:8000")


def test_events_can_go_through_another_address(register):
    _, manifest = register("http://localhost:8000", "https://smee.io/abc")
    assert manifest["hook_attributes"] == {"url": "https://smee.io/abc", "active": True}


def test_problems_are_explained_without_a_traceback(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit, match="must look like https://example.com"):
        main(["setup-github", "--url", "example.com"])
    monkeypatch.setenv("PUBLIC_URL", "https://example.com")
    with pytest.raises(SystemExit, match="example.com needs the GITHUB_ settings"):
        main([])
