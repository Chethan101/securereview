"""Puts the web app together: the API, the scan queue and the frontend files."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .config import Settings
from .database import connect
from .jobs import CeleryQueue, LocalQueue
from .routes import router


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    sessions = connect(settings.database_url)
    queue = CeleryQueue(sessions) if settings.redis_url else LocalQueue(sessions)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        queue.start()
        yield
        queue.stop()
        sessions.kw["bind"].dispose()

    app = FastAPI(title="SecureReview", lifespan=lifespan)
    app.state.sessions = sessions
    app.state.queue = queue
    app.include_router(router)
    app.add_exception_handler(RequestValidationError, invalid_input)

    @app.api_route("/api/{path:path}", methods=["GET", "POST", "DELETE"], include_in_schema=False)
    def unknown_endpoint(path: str) -> None:
        raise HTTPException(404, "There is no such API endpoint.")

    if (settings.frontend_dir / "index.html").is_file():
        app.mount("/", Frontend(directory=settings.frontend_dir, html=True))
    else:

        @app.get("/", include_in_schema=False)
        def frontend_missing() -> PlainTextResponse:
            return PlainTextResponse(
                "The API is running, but the frontend is not built yet.\n"
                "Run `npm install` and `npm run build` in the frontend folder, then restart.\n"
            )

    app.add_middleware(BodyLimit, max_bytes=settings.max_upload_mb * 1_000_000)
    # Stops other websites from reaching a local server through a DNS name they control.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)
    return app


def invalid_input(_: Request, error: RequestValidationError) -> JSONResponse:
    """Explain what is wrong in one sentence.

    FastAPI's own answer repeats the input, which can be huge or impossible to encode.
    """
    first = error.errors()[0]
    if first["type"] == "value_error":  # raised by our own checks, so already a full sentence
        message = str(first["ctx"]["error"])
    else:
        message = f"{first['loc'][-1]}: {first['msg']}"
    return JSONResponse({"detail": message}, 422)


class Frontend(StaticFiles):
    """The built frontend. The browser handles its page addresses, so those get index.html."""

    async def get_response(self, path: str, scope: Scope):
        path = path.replace("\\", "/")  # Windows
        try:
            response = await super().get_response(path, scope)
        except StarletteHTTPException as error:
            is_page = "." not in path.rpartition("/")[2]
            if error.status_code != 404 or not is_page:
                raise
            response = await super().get_response("index.html", scope)
        response.headers["X-Content-Type-Options"] = "nosniff"
        if path.startswith("assets/"):
            # These names contain a hash of the content, so a file never changes.
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        else:
            response.headers["Cache-Control"] = "no-cache"
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; img-src 'self' data:; object-src 'none'; "
                "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
            )
        return response


class BodyLimit:
    """Refuses requests that are too large, before they fill up the memory or the disk."""

    def __init__(self, app: ASGIApp, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > self.max_bytes:
                limit = self.max_bytes // 1_000_000
                raise HTTPException(413, f"This is too large. The limit is {limit} MB.")
            return message

        await self.app(scope, limited_receive, send)
