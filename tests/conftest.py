import textwrap

import pytest

from securereview import Finding, scan_source


@pytest.fixture
def scan():
    """Scan a snippet and return its findings. Fails if the snippet does not parse."""

    def _scan(code: str, path: str = "app.py") -> list[Finding]:
        result = scan_source(textwrap.dedent(code), path)
        assert not result.errors, result.errors
        return result.findings

    return _scan
