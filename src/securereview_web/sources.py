"""Getting the Python files out of what people submit.

Everything here is untrusted. Archives are read in memory and never unpacked to disk.
"""

from __future__ import annotations

import io
import re
import stat
import time
import zipfile
from collections.abc import Iterator

import httpx

from securereview import is_scannable
from securereview.engine import MAX_FILE_BYTES

MAX_FILES = 5_000
MAX_UNPACKED_BYTES = 100_000_000
MAX_DOWNLOAD_BYTES = 100_000_000
DOWNLOAD_SECONDS = 120

REPOSITORY = re.compile(
    r"(?:(?:https?://)?(?:www\.)?github\.com/)?"
    r"(?P<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/(?P<name>[A-Za-z0-9._-]{1,100}?)(?:\.git)?/?"
)


class SourceError(Exception):
    """The submitted code cannot be scanned. The message is shown to the person."""


def repository_name(text: str) -> str:
    """`owner/name` from a GitHub link or from the name itself."""
    match = REPOSITORY.fullmatch(text.strip())
    if match is None or match["name"] in {".", ".."}:
        raise ValueError("Enter a repository like owner/name or https://github.com/owner/name")
    return f"{match['owner']}/{match['name']}".lower()


def read_zip(content: bytes, *, strip_root: bool = False) -> Iterator[tuple[str, bytes]]:
    """The Python files in a zip archive, as pairs of a path and its content.

    `strip_root` drops the top folder, which GitHub names after the commit.
    """
    try:
        archive = zipfile.ZipFile(io.BytesIO(content))
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError):
        raise SourceError("This is not a valid zip file.") from None

    files: list[tuple[str, zipfile.ZipInfo]] = []
    for info in archive.infolist():
        path = info.filename.replace("\\", "/")
        if strip_root:
            path = path.partition("/")[2]
        is_link = stat.S_ISLNK(info.external_attr >> 16)
        if is_scannable(path) and not info.is_dir() and not is_link:
            files.append((path, info))

    if not files:
        raise SourceError("There are no Python files in it.")
    if len(files) > MAX_FILES:
        raise SourceError(f"It has {len(files):,} Python files. The limit is {MAX_FILES:,}.")
    # Files over the size limit are skipped by the scanner, so only their first part is read.
    if sum(min(info.file_size, MAX_FILE_BYTES + 1) for _, info in files) > MAX_UNPACKED_BYTES:
        raise SourceError(f"It has more than {MAX_UNPACKED_BYTES // 1_000_000} MB of Python code.")

    for path, info in files:
        try:
            with archive.open(info) as file:
                data = file.read(MAX_FILE_BYTES + 1)
        except Exception as error:  # each compression method raises its own errors
            if info.flag_bits & 0x1:
                raise SourceError("The zip file is protected with a password.") from None
            raise SourceError(f"The zip file is damaged. Reading {path} failed.") from error
        yield path, data


def download_repository(name: str) -> bytes:
    """The default branch of a public GitHub repository, as a zip archive."""
    deadline = time.monotonic() + DOWNLOAD_SECONDS
    content = bytearray()
    try:
        with httpx.stream(
            "GET", f"https://github.com/{name}/archive/HEAD.zip", follow_redirects=True, timeout=20
        ) as response:
            if response.status_code == 404:
                raise SourceError(
                    f"GitHub has no public repository called {name}. "
                    "Private repositories are not supported yet."
                )
            if response.status_code != 200:
                raise SourceError(
                    f"GitHub answered with error {response.status_code}. Try again later."
                )
            for chunk in response.iter_bytes():
                content += chunk
                if len(content) > MAX_DOWNLOAD_BYTES:
                    limit = MAX_DOWNLOAD_BYTES // 1_000_000
                    raise SourceError(f"The repository is larger than {limit} MB.")
                if time.monotonic() > deadline:
                    raise SourceError("Downloading the repository took too long.")
    except httpx.HTTPError:
        raise SourceError("GitHub cannot be reached. Check the internet connection.") from None
    return bytes(content)
