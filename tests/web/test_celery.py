"""A real worker in its own process. Needs Redis: set TEST_REDIS_URL to run this."""

import os
import subprocess
import sys
import time

import pytest
from fastapi.testclient import TestClient

from securereview_web.app import create_app

REDIS_URL = os.environ.get("TEST_REDIS_URL")
BAD = "import os\nos.system('ls ' + path)\n"


@pytest.mark.skipif(not REDIS_URL, reason="TEST_REDIS_URL is not set")
def test_a_worker_does_the_scans(settings, monkeypatch, tmp_path):
    # The worker, and the Celery app in this process, read the environment.
    monkeypatch.setenv("REDIS_URL", REDIS_URL)
    monkeypatch.setenv("DATABASE_URL", settings.database_url)
    settings.redis_url = REDIS_URL
    with TestClient(create_app(settings), base_url="http://localhost") as client:
        first = client.post("/api/scans", json={"code": BAD}).json()
        time.sleep(1)
        assert client.get(f"/api/scans/{first['id']}").json()["status"] == "queued"

        command = [sys.executable, "-m", "celery", "-A", "securereview_web.worker", "worker"]
        with open(tmp_path / "worker.log", "w") as log:
            worker = subprocess.Popen([*command, "--pool=solo"], stdout=log, stderr=log)
        try:
            scans = [first] + [
                client.post("/api/scans", json={"code": BAD}).json() for _ in range(3)
            ]
            deadline = time.monotonic() + 60
            for scan in scans:
                while (result := client.get(f"/api/scans/{scan['id']}").json())["status"] != "done":
                    assert time.monotonic() < deadline, (tmp_path / "worker.log").read_text()
                    time.sleep(0.2)
                assert result["high"] == 1
        finally:
            worker.kill()
            worker.wait()
