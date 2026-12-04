"""End-to-end checks with an isolated temporary SQLite database.

These tests prove that registration, login and SQL-injection rejection work
without needing MySQL credentials. The production driver remains MySQL.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

_TMP = tempfile.TemporaryDirectory()
os.environ["DB_DRIVER"] = "sqlite"
os.environ["DB_PATH"] = str(Path(_TMP.name) / "lab11_test.sqlite3")
os.environ["SECRET_KEY"] = "test-only-secret"

from app.bootstrap import create_app  # noqa: E402
from app.db import init_db  # noqa: E402

PAYLOADS = [
    line.strip()
    for line in Path(__file__).with_name("sqli_payloads.txt").read_text(encoding="utf-8").splitlines()
    if line.strip()
]


class AppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = create_app()
        with cls.app.app_context():
            init_db()

    @classmethod
    def tearDownClass(cls) -> None:
        _TMP.cleanup()

    def setUp(self) -> None:
        self.client = self.app.test_client()

    def test_register_then_login(self) -> None:
        response = self.client.post(
            "/register",
            data={
                "username": "alice_01",
                "password": "S3cretPass!",
                "confirm": "S3cretPass!",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Account created", response.data)

        response = self.client.post(
            "/login",
            data={"username": "alice_01", "password": "S3cretPass!"},
            follow_redirects=True,
        )
        self.assertIn(b"Welcome, alice_01", response.data)
        self.assertIn(b"Dashboard", response.data)

    def test_duplicate_registration_is_rejected(self) -> None:
        data = {"username": "dup_user", "password": "S3cretPass!", "confirm": "S3cretPass!"}
        self.client.post("/register", data=data, follow_redirects=True)
        response = self.client.post("/register", data=data, follow_redirects=True)
        self.assertIn(b"already taken", response.data)

    def test_sqli_login_payloads_fail(self) -> None:
        self.client.post(
            "/register",
            data={
                "username": "bob_02",
                "password": "S3cretPass!",
                "confirm": "S3cretPass!",
            },
            follow_redirects=True,
        )
        self.client.post("/logout")

        for payload in PAYLOADS:
            with self.subTest(payload=payload):
                response = self.client.post(
                    "/login",
                    data={"username": payload, "password": "anything"},
                    follow_redirects=True,
                )
                self.assertIn(b"Invalid username or password", response.data)
                self.assertNotIn(b"Dashboard", response.data)

    def test_dashboard_requires_login(self) -> None:
        response = self.client.get("/dashboard", follow_redirects=True)
        self.assertIn(b"Please log in first", response.data)


if __name__ == "__main__":
    unittest.main()
