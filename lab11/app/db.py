"""Database access layer.

MySQL via PyMySQL is the target. A SQLite driver is available as an isolated
local fallback (DB_DRIVER=sqlite) so the project can be verified without
MySQL credentials.

Every value passed to SQL goes through execute()/query_one() as a bound
parameter. No user input is ever concatenated or interpolated into SQL.
"""
from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Iterable, Mapping

import pymysql
from flask import current_app, g

BASE_DIR = Path(__file__).resolve().parent.parent


def get_db():
    """Open (or reuse) a connection for the current request."""
    if "db" not in g:
        config = current_app.config
        if config["DB_DRIVER"] == "sqlite":
            connection = sqlite3.connect(config["DB_PATH"])
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
        else:
            connection = pymysql.connect(
                host=config["DB_HOST"],
                port=config["DB_PORT"],
                user=config["DB_USER"],
                password=config["DB_PASSWORD"],
                database=config["DB_NAME"],
                charset=config["DB_CHARSET"],
                cursorclass=pymysql.cursors.DictCursor,
                autocommit=False,
            )
        g.db = connection
    return g.db


def close_db(_error: BaseException | None = None) -> None:
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def _translate(sql: str) -> str:
    """Use the driver's placeholder style for the same query text."""
    if current_app.config["DB_DRIVER"] == "sqlite":
        return sql.replace("%s", "?")
    return sql


def query_one(sql: str, params: Iterable[Any] | Mapping[str, Any] = ()):
    """Run a read query with bound parameters and return one row or None."""
    with closing(get_db().cursor()) as cursor:
        cursor.execute(_translate(sql), params)
        return cursor.fetchone()


def execute(sql: str, params: Iterable[Any] | Mapping[str, Any] = ()) -> int:
    """Run a write query with bound parameters and return the new row id."""
    connection = get_db()
    with closing(connection.cursor()) as cursor:
        cursor.execute(_translate(sql), params)
        connection.commit()
        return int(cursor.lastrowid or 0)


def init_db() -> None:
    """Create the tables from the schema file for the configured driver."""
    filename = "schema_sqlite.sql" if current_app.config["DB_DRIVER"] == "sqlite" else "schema.sql"
    script = (BASE_DIR / "database" / filename).read_text(encoding="utf-8")

    connection = get_db()
    with closing(connection.cursor()) as cursor:
        for statement in script.split(";"):
            statement = statement.strip()
            if statement:
                cursor.execute(_translate(statement))
    connection.commit()
