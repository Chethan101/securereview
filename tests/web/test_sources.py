import io
import stat
import zipfile

import httpx
import pytest

from securereview_web import sources
from securereview_web.sources import SourceError, download_repository, read_zip, repository_name


def make_zip(entries, compression=zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return buffer.getvalue()


@pytest.mark.parametrize(
    "text",
    [
        "owner/name",
        " Owner/Name ",
        "https://github.com/owner/name",
        "http://www.github.com/owner/name/",
        "github.com/owner/name.git",
    ],
)
def test_repository_names(text):
    assert repository_name(text) == "owner/name"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "owner",
        "owner/..",
        "owner/name/tree/main",
        "https://gitlab.com/owner/name",
        "https://github.com.evil.example/owner/name",
        "https://github.com@evil.example/owner",
        "owner/name?x=1",
        "owner/na me",
        "../name",
    ],
)
def test_other_addresses_are_refused(text):
    with pytest.raises(ValueError):
        repository_name(text)


def test_zip_paths_are_only_names():
    content = make_zip([("../../evil.py", "a"), ("C:\\temp\\b.py", "b"), ("/c.py", "c")])
    assert dict(read_zip(content)) == {"../../evil.py": b"a", "C:/temp/b.py": b"b", "/c.py": b"c"}


def test_links_in_a_zip_are_skipped():
    link = zipfile.ZipInfo("link.py")
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    assert dict(read_zip(make_zip([(link, "/etc/passwd"), ("a.py", "x")]))) == {"a.py": b"x"}


def test_only_the_start_of_a_huge_file_is_read():
    files = dict(read_zip(make_zip([("big.py", "#" * 50_000_000)])))
    assert len(files["big.py"]) == 1_000_001


def test_zip_bomb_is_refused(monkeypatch):
    monkeypatch.setattr(sources, "MAX_UNPACKED_BYTES", 5_000_000)
    content = make_zip([(f"{n}.py", "#" * 900_000) for n in range(10)])
    assert len(content) < 50_000
    with pytest.raises(SourceError, match="more than 5 MB"):
        list(read_zip(content))


def test_too_many_files_are_refused(monkeypatch):
    monkeypatch.setattr(sources, "MAX_FILES", 3)
    with pytest.raises(SourceError, match="4 Python files"):
        list(read_zip(make_zip([(f"{n}.py", "") for n in range(4)])))


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"not a zip", "not a valid zip"),
        (b"", "not a valid zip"),
        (make_zip([("a.txt", "x")]), "no Python files"),
        (make_zip([("a.py", "x" * 5000)])[:60] + b"\0" * 100, "not a valid zip"),
    ],
)
def test_bad_archives(content, message):
    with pytest.raises(SourceError, match=message):
        list(read_zip(content))


def test_damaged_file_in_a_zip():
    content = bytearray(make_zip([("a.py", "print('hello')")], zipfile.ZIP_STORED))
    content[content.index(b"hello")] = ord("j")
    with pytest.raises(SourceError, match="damaged"):
        list(read_zip(bytes(content)))


def test_password_protected_zip():
    content = bytearray(make_zip([("a.py", "x")]))
    for signature, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        content[content.index(signature) + offset] |= 1  # the "encrypted" flag
    with pytest.raises(SourceError, match="password"):
        list(read_zip(bytes(content)))


@pytest.fixture
def github(monkeypatch):
    """Answer download requests with the given handler instead of using the internet."""

    def install(handler):
        def stream(method, url, **options):
            options.pop("timeout")
            client = httpx.Client(transport=httpx.MockTransport(handler), **options)
            return client.stream(method, url)

        monkeypatch.setattr(sources.httpx, "stream", stream)

    return install


def test_download(github):
    requested = []

    def handler(request):
        requested.append(str(request.url))
        return httpx.Response(200, content=b"zip")

    github(handler)
    assert download_repository("owner/name") == b"zip"
    assert requested == ["https://github.com/owner/name/archive/HEAD.zip"]


@pytest.mark.parametrize(
    ("status", "message"), [(404, "no public repository called owner/name"), (500, "error 500")]
)
def test_download_errors(github, status, message):
    github(lambda request: httpx.Response(status))
    with pytest.raises(SourceError, match=message):
        download_repository("owner/name")


def test_download_without_internet(github):
    def handler(request):
        raise httpx.ConnectError("no route")

    github(handler)
    with pytest.raises(SourceError, match="cannot be reached"):
        download_repository("owner/name")


def test_large_repository_is_refused(github, monkeypatch):
    monkeypatch.setattr(sources, "MAX_DOWNLOAD_BYTES", 1_000_000)
    github(lambda request: httpx.Response(200, content=b"x" * 1_000_001))
    with pytest.raises(SourceError, match="larger than 1 MB"):
        download_repository("owner/name")
