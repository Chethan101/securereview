"""`securereview-web`: starts the web app, or connects it to GitHub."""

from __future__ import annotations

import argparse
import logging
import os
import sys

import uvicorn
from pydantic import ValidationError

from .app import create_app
from .config import LOCAL_HOSTS, Settings, explain
from .database import migrate
from .setup_github import SetupError, setup_github


def main(arguments: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="securereview-web", description="Start SecureReview.")
    parser.add_argument("--host", default="127.0.0.1", help="use 0.0.0.0 on a server")
    parser.add_argument("--port", type=int, default=os.environ.get("PORT", 8000))
    setup = parser.add_subparsers(dest="command").add_parser(
        "setup-github", help="create a GitHub App for the login and for pull requests"
    )
    setup.add_argument("--url", required=True, help="address of the site: https://example.com")
    setup.add_argument(
        "--webhook-url", help="where GitHub sends events, if that is not the site itself"
    )
    args = parser.parse_args(arguments)
    try:
        if args.command == "setup-github":
            file = setup_github(args.url, args.webhook_url)
            print(f"The keys of your GitHub App are in {file.resolve()}. Keep that file secret.")
        else:
            _serve(args.host, args.port)
    except SetupError as error:
        sys.exit(str(error))
    except ValidationError as error:
        sys.exit("\n".join(["The settings are not valid.", *map(explain, error.errors())]))


def _serve(host: str, port: int) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("alembic").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)

    settings = Settings()
    migrate(settings.database_url)
    if host not in LOCAL_HOSTS and not settings.github_enabled:
        print("Warning: there is no login, so anyone who can reach this computer sees all scans.")
    address = f"http://localhost:{port}" if host in LOCAL_HOSTS else settings.public_url
    print(f"SecureReview is running at {address}  (stop it with Ctrl+C)")
    uvicorn.run(create_app(settings), host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
