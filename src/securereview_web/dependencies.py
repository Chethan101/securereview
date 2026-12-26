"""What the endpoints need: the database, the queue, and who is asking."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import Settings
from .github import GitHubApp
from .jobs import Queue
from .models import LOCAL_USER_ID, Login, User, now


def get_session(request: Request) -> Iterator[Session]:
    with request.app.state.sessions() as session:
        yield session


def get_queue(request: Request) -> Queue:
    return request.app.state.queue


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_github(request: Request) -> GitHubApp:
    github = request.app.state.github
    if github is None:
        raise HTTPException(404, "This site is not connected to GitHub.")
    return github


SessionDep = Annotated[Session, Depends(get_session)]
QueueDep = Annotated[Queue, Depends(get_queue)]
SettingsDep = Annotated[Settings, Depends(get_settings)]
GitHubDep = Annotated[GitHubApp, Depends(get_github)]


def cookie_name(settings: Settings, name: str) -> str:
    # Browsers only accept __Host- cookies from this exact site over HTTPS, so another site on
    # a neighbouring subdomain cannot plant one.
    return f"__Host-{name}" if settings.is_https else name


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def find_user(request: Request, session: SessionDep, settings: SettingsDep) -> User | None:
    """Who is signed in, if anyone."""
    if not settings.github_enabled:
        return session.get_one(User, LOCAL_USER_ID)
    token = request.cookies.get(cookie_name(settings, "session"))
    if not token:
        return None
    return session.scalar(
        select(User)
        .join(Login, Login.user_id == User.id)
        .where(Login.token_hash == hash_token(token), Login.expires_at > now())
    )


def refuse_other_websites(request: Request) -> None:
    """A page on another site can make the browser send requests here. Browsers mark those."""
    if request.headers.get("sec-fetch-site") in {"cross-site", "same-site"} and (
        request.method not in {"GET", "HEAD"}
    ):
        raise HTTPException(403, "This request came from another website.")


def require_user(request: Request, user: Annotated[User | None, Depends(find_user)]) -> User:
    refuse_other_websites(request)
    if user is None:
        raise HTTPException(401, "Sign in to continue.")
    return user


MaybeUserDep = Annotated[User | None, Depends(find_user)]
UserDep = Annotated[User, Depends(require_user)]
