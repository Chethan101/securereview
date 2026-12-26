"""Receives events from GitHub, such as a new pull request."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Annotated, Any
from urllib.parse import parse_qs

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy import select

from .auth import save_account
from .dependencies import GitHubDep, QueueDep, SessionDep, SettingsDep
from .models import Scan, Source, Status
from .scans import get_project, start_scan

router = APIRouter(prefix="/api")

# The pull request is new, has new commits or is open again.
ACTIONS = {"opened", "synchronize", "reopened"}


async def event_body(
    request: Request,
    github: GitHubDep,  # answers 404 if there is no GitHub App
    settings: SettingsDep,
    x_hub_signature_256: Annotated[str, Header()] = "",
) -> dict[str, Any]:
    """The event, but only if GitHub sent it. The signature proves that the sender knows the
    secret, which only GitHub and this server have."""
    body = await request.body()
    secret = settings.github_webhook_secret.get_secret_value().encode()
    expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected.encode(), x_hub_signature_256.encode()):
        raise HTTPException(401, "The signature is missing or wrong.")
    if request.headers.get("content-type", "").startswith("application/x-www-form-urlencoded"):
        body = parse_qs(body)[b"payload"][0]
    return json.loads(body)


@router.post("/github/webhook", status_code=202, include_in_schema=False)
def github_event(
    event: Annotated[dict[str, Any], Depends(event_body)],
    session: SessionDep,
    queue: QueueDep,
    x_github_event: Annotated[str, Header()] = "",
) -> dict[str, str]:
    if x_github_event != "pull_request" or event["action"] not in ACTIONS:
        return {"result": "ignored"}

    repository, pull = event["repository"], event["pull_request"]
    commit = pull["head"]["sha"]
    # Results belong to the owner of the repository, not to whoever opened the pull request.
    owner = save_account(session, repository["owner"])
    name = repository["full_name"]
    project = get_project(session, owner, name.lower())
    session.commit()

    # GitHub can send an event twice, and reopening does not change the code.
    reviewed = session.scalar(
        select(Scan.id).where(
            Scan.project_id == project.id,
            Scan.pull_number == pull["number"],
            Scan.commit == commit,
            Scan.status != Status.FAILED,
        )
    )
    if reviewed:
        return {"result": "already reviewed"}
    start_scan(
        session,
        queue,
        owner,
        project.name,
        source=Source.PULL_REQUEST,
        label=f"{name}#{pull['number']}",
        installation_id=event["installation"]["id"],
        pull_number=pull["number"],
        commit=commit,
    )
    return {"result": "review started"}
