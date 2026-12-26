import threading
import time
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from securereview import scan_source
from securereview_web import jobs
from securereview_web.app import create_app
from securereview_web.models import Project, Scan, Source, Status, Upload, now

BAD = b"import os\nos.system('ls ' + path)\n"


@pytest.fixture
def add_scan(sessions):
    def add(**values):
        with sessions.begin() as session:
            project = session.scalars(select(Project)).first() or Project(name="A", owner_id=0)
            scan = Scan(project=project, source=Source.PASTE, label="a.py", **values)
            session.add(scan)
            session.flush()
            session.add(Upload(scan_id=scan.id, content=BAD))
            return scan.id

    return add


@pytest.fixture
def status_of(sessions):
    def status(scan_id):
        with sessions() as session:
            return session.get(Scan, scan_id).status

    return status


def wait_until(condition):
    deadline = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < deadline, "took too long"
        time.sleep(0.02)


def test_scan_runs_in_the_background(settings):
    with TestClient(create_app(settings), base_url="http://localhost") as client:
        scan = client.post("/api/scans", json={"code": BAD.decode()}).json()
        assert scan["status"] == "queued"
        wait_until(lambda: client.get(f"/api/scans/{scan['id']}").json()["status"] == "done")
        assert client.get(f"/api/scans/{scan['id']}").json()["high"] == 1


def test_unfinished_scans_continue_after_a_restart(sessions, add_scan, status_of):
    waiting = add_scan()
    interrupted = add_scan(status=Status.RUNNING, started_at=now())
    queue = jobs.LocalQueue(sessions)
    queue.start()
    wait_until(lambda: status_of(waiting) == status_of(interrupted) == Status.DONE)
    queue.stop()


def test_stopping_the_server_interrupts_a_scan(sessions, add_scan, status_of, monkeypatch):
    started, release = threading.Event(), threading.Event()

    def slow_files(sessions, scan_id):
        yield "a.py", b""
        started.set()
        release.wait(5)
        yield "b.py", b""

    monkeypatch.setattr(jobs, "_load_files", slow_files)
    scan_id = add_scan()
    queue = jobs.LocalQueue(sessions)
    queue.submit(scan_id)
    assert started.wait(5)
    threading.Timer(0.1, release.set).start()
    queue.stop()
    assert status_of(scan_id) == Status.RUNNING  # so the next start picks it up


def test_a_scan_is_only_done_once(sessions, add_scan, monkeypatch):
    calls = []
    monkeypatch.setattr(jobs, "_store", lambda *args: calls.append(args))
    scan_id = add_scan()
    jobs.run_scan(sessions, scan_id)
    jobs.run_scan(sessions, scan_id)
    assert len(calls) == 1


def test_a_scan_that_was_done_twice_is_stored_once(sessions, add_scan):
    scan_id = add_scan(status=Status.RUNNING)
    for _ in range(2):
        jobs._store(sessions, scan_id, scan_source(BAD.decode()))
    with sessions() as session:
        assert len(session.get(Scan, scan_id).findings) == 1


def test_a_scan_left_behind_by_a_dead_worker_is_taken_over(sessions, add_scan, status_of):
    recent = add_scan(status=Status.RUNNING, started_at=now() - timedelta(minutes=1))
    old = add_scan(status=Status.RUNNING, started_at=now() - timedelta(hours=1))
    for scan_id in (recent, old):
        jobs.run_scan(sessions, scan_id)
    assert (status_of(recent), status_of(old)) == (Status.RUNNING, Status.DONE)


def test_time_limit(sessions, add_scan, monkeypatch):
    monkeypatch.setattr(jobs, "TIME_LIMIT", 0)
    monkeypatch.setattr(jobs, "_load_files", lambda *args: iter([("a.py", b"")] * 3))
    monkeypatch.setattr(jobs.time, "monotonic", iter(range(100)).__next__)
    scan_id = add_scan()
    jobs.run_scan(sessions, scan_id)
    with sessions() as session:
        scan = session.get(Scan, scan_id)
        assert scan.status == Status.FAILED
        assert "took longer than" in scan.error


def test_scan_deleted_while_it_runs(sessions, add_scan, monkeypatch):
    scan_id = add_scan()

    def files(sessions, scan_id):
        yield "a.py", BAD
        with sessions.begin() as session:
            session.delete(session.get(Scan, scan_id))

    monkeypatch.setattr(jobs, "_load_files", files)
    jobs.run_scan(sessions, scan_id)
    with sessions() as session:
        assert session.get(Scan, scan_id) is None


def test_long_results_are_cut_but_counted(sessions, add_scan, monkeypatch):
    monkeypatch.setattr(jobs, "MAX_STORED_FINDINGS", 2)
    monkeypatch.setattr(jobs, "_load_files", lambda *args: [(f"{n}.py", BAD) for n in range(5)])
    scan_id = add_scan()
    jobs.run_scan(sessions, scan_id)
    with sessions() as session:
        scan = session.get(Scan, scan_id)
        assert (scan.high, len(scan.findings)) == (5, 2)


def test_unavailable_queue_is_reported(app, client, sessions):
    class BrokenQueue(jobs.CeleryQueue):
        def submit(self, scan_id):
            raise jobs.QueueUnavailable

    app.state.queue = BrokenQueue(sessions)
    response = client.post("/api/scans", json={"code": "x = 1"})
    assert response.status_code == 503
    scan = client.get("/api/scans").json()["items"][0]
    assert (scan["status"], scan["error"]) == ("failed", response.json()["detail"])
