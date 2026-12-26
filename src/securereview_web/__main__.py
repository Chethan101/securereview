"""`securereview-web`: starts the whole app on this computer."""

from __future__ import annotations

import argparse
import logging

import uvicorn

from .app import create_app
from .config import Settings
from .database import migrate


def main() -> None:
    parser = argparse.ArgumentParser(prog="securereview-web", description="Start SecureReview.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("alembic").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)

    settings = Settings()
    migrate(settings.database_url)
    print(f"SecureReview is running at http://localhost:{args.port}  (stop it with Ctrl+C)")
    uvicorn.run(create_app(settings), host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
