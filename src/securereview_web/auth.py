"""Signing in with GitHub.

We send people to GitHub, which sends them back with a code. The code tells us who they are.
After that the browser keeps a random token in a cookie, and the database has its hash.
"""

from __future__ import annotations

import hmac
import logging
import re
import secrets
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy import delete
from sqlalchemy.orm import Session

from . import schemas
from .config import Settings
from .database import insert_missing
from .dependencies import (
    GitHubDep,
    MaybeUserDep,
    SessionDep,
    SettingsDep,
    UserDep,
    cookie_name,
    hash_token,
)
from .github import GitHubError
from .models import Login, User, now

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api")

LOGIN_DAYS = 30
MINUTES_TO_SIGN_IN = 10
PAGE = re.compile(r"/|(/[A-Za-z0-9-]+)+")  # only our own pages, never another site


@router.get("/me", response_model=schemas.MeOut)
def me(request: Request, user: MaybeUserDep, settings: SettingsDep):
    """Who is signed in, and what this site offers."""
    github = request.app.state.github
    return {
        "user": user,
        "login_required": settings.github_enabled,
        "install_url": github.install_url if github else None,
    }


@router.get("/auth/login", include_in_schema=False)
def login(github: GitHubDep, settings: SettingsDep, next: str = "/"):
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    response = _redirect(github.login_url(state, verifier))
    page = next if PAGE.fullmatch(next) else "/"
    # Ties the answer from GitHub to this browser. The parts cannot contain a dot.
    value = f"{state}.{verifier}.{page}"
    _set_cookie(response, settings, "login", value, timedelta(minutes=MINUTES_TO_SIGN_IN))
    return response


@router.get("/auth/callback", include_in_schema=False)
def callback(
    request: Request,
    session: SessionDep,
    github: GitHubDep,
    settings: SettingsDep,
    code: str = "",
    state: str = "",
):
    cookie = request.cookies.get(cookie_name(settings, "login"), "")
    expected, _, rest = cookie.partition(".")
    verifier, _, page = rest.partition(".")
    response = _redirect("/?login=failed")
    if code and expected and hmac.compare_digest(state.encode(), expected.encode()):
        try:
            user = save_account(session, github.account(code, verifier))
        except GitHubError as error:
            logger.warning("A login failed: %s", error)
        else:
            response = _redirect(page if PAGE.fullmatch(page) else "/")
            _set_cookie(
                response, settings, "session", _start_login(session, user), timedelta(LOGIN_DAYS)
            )
            session.commit()
    _delete_cookie(response, settings, "login")
    return response


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request, response: Response, user: UserDep, session: SessionDep, settings: SettingsDep
) -> None:
    token = request.cookies.get(cookie_name(settings, "session"), "")
    session.execute(delete(Login).where(Login.token_hash == hash_token(token)))
    session.commit()
    _delete_cookie(response, settings, "session")


def save_account(session: Session, account: dict[str, Any]) -> User:
    """Add a GitHub account to our users, or update its name and picture."""
    details = {
        "login": account["login"],
        "avatar_url": account.get("avatar_url") or "",
        "is_organization": account.get("type") == "Organization",
    }
    insert_missing(session, User, id=account["id"], **details)
    user = session.get_one(User, account["id"])
    for name, value in details.items():
        setattr(user, name, value)
    return user


def _start_login(session: Session, user: User) -> str:
    token = secrets.token_urlsafe(32)
    expires = now() + timedelta(days=LOGIN_DAYS)
    session.execute(delete(Login).where(Login.expires_at < now()))
    session.add(Login(token_hash=hash_token(token), user_id=user.id, expires_at=expires))
    return token


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status.HTTP_303_SEE_OTHER, headers={"Cache-Control": "no-store"})


def _set_cookie(
    response: Response, settings: Settings, name: str, value: str, lifetime: timedelta
) -> None:
    response.set_cookie(
        cookie_name(settings, name),
        value,
        max_age=int(lifetime.total_seconds()),
        secure=settings.is_https,
        httponly=True,  # scripts cannot read it
        samesite="lax",  # not sent when another site submits a form or script request to us
    )


def _delete_cookie(response: Response, settings: Settings, name: str) -> None:
    response.delete_cookie(
        cookie_name(settings, name), secure=settings.is_https, httponly=True, samesite="lax"
    )
