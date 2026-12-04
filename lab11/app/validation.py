"""Server-side input validation.

This is a second layer of defence. The primary defence against SQL injection is
the bound-parameter queries in app/db.py: even if validation were removed, the
payloads would be treated as literal strings, never as SQL code.
"""
from __future__ import annotations

import re

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,64}$")
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128
MAX_LOGIN_USERNAME_LENGTH = 64


def validate_username(raw: str) -> tuple[str | None, str | None]:
    """Strict validation for registration (rejects quotes, spaces, comments)."""
    value = (raw or "").strip()
    if not USERNAME_RE.fullmatch(value):
        return None, "Username must be 3-64 characters: letters, digits and underscore only."
    return value, None


def validate_password(raw: str) -> tuple[str | None, str | None]:
    value = raw or ""
    if not (MIN_PASSWORD_LENGTH <= len(value) <= MAX_PASSWORD_LENGTH):
        return None, (
            f"Password must be {MIN_PASSWORD_LENGTH}-{MAX_PASSWORD_LENGTH} characters."
        )
    return value, None


def validate_login_username(raw: str) -> tuple[str | None, str | None]:
    """Length check only for login.

    We deliberately allow quotes and SQL-looking characters here so the login
    form can be used to demonstrate that bound parameters alone stop injection.
    """
    value = (raw or "").strip()
    if not value or len(value) > MAX_LOGIN_USERNAME_LENGTH:
        return None, "Invalid username or password."
    return value, None
