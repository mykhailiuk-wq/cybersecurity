"""Application factory and configuration."""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask

from .db import close_db

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _as_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def create_app() -> Flask:
    app = Flask(
        __name__,
        template_folder=str(BASE_DIR / "public" / "templates"),
        static_folder=str(BASE_DIR / "public" / "static"),
        static_url_path="/static",
    )

    app.config.update(
        SECRET_KEY=os.getenv("SECRET_KEY", "dev-only-secret-change-me"),
        FLASK_DEBUG=_as_bool("FLASK_DEBUG", False),
        DB_DRIVER=os.getenv("DB_DRIVER", "mysql").strip().lower(),
        DB_HOST=os.getenv("DB_HOST", "127.0.0.1"),
        DB_PORT=int(os.getenv("DB_PORT", "3306")),
        DB_USER=os.getenv("DB_USER", "lab11"),
        DB_PASSWORD=os.getenv("DB_PASSWORD", ""),
        DB_NAME=os.getenv("DB_NAME", "lab11"),
        DB_CHARSET=os.getenv("DB_CHARSET", "utf8mb4"),
        DB_PATH=os.getenv("DB_PATH", str(BASE_DIR / "database" / "lab11_dev.sqlite3")),
    )

    app.teardown_appcontext(close_db)

    from .routes import bp

    app.register_blueprint(bp)
    return app
