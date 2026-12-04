"""Password hashing helpers (Python equivalents of PHP's password_hash/verify)."""
from __future__ import annotations

from werkzeug.security import check_password_hash, generate_password_hash

# PBKDF2-HMAC-SHA256 with a high iteration count. Werkzeug stores the algorithm,
# iterations and salt together with the hash in the database column.
HASH_METHOD = "pbkdf2:sha256:260000"


def hash_password(password: str) -> str:
    return generate_password_hash(password, method=HASH_METHOD)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return check_password_hash(password_hash, password)
    except (TypeError, ValueError):
        return False
