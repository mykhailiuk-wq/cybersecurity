"""Unit tests for validation and password hashing (no database needed)."""
from __future__ import annotations

import unittest
from pathlib import Path

from app.security import hash_password, verify_password
from app.validation import validate_login_username, validate_password, validate_username

PAYLOADS = [
    line.strip()
    for line in Path(__file__).with_name("sqli_payloads.txt").read_text(encoding="utf-8").splitlines()
    if line.strip()
]


class ValidationTests(unittest.TestCase):
    def test_registration_rejects_every_payload(self):
        for payload in PAYLOADS:
            with self.subTest(payload=payload):
                self.assertIsNone(validate_username(payload)[0])

    def test_registration_accepts_a_normal_username(self):
        self.assertEqual(validate_username("alice_01"), ("alice_01", None))

    def test_password_policy(self):
        self.assertIsNone(validate_password("short")[0])
        self.assertEqual(validate_password("S3cretPass!")[0], "S3cretPass!")

    def test_login_keeps_payload_as_data_for_the_parameterized_query(self):
        for payload in PAYLOADS:
            with self.subTest(payload=payload):
                value, error = validate_login_username(payload)
                self.assertIsNone(error)
                self.assertEqual(value, payload)

    def test_password_hashes_are_salted_and_verifiable(self):
        first = hash_password("S3cretPass!")
        second = hash_password("S3cretPass!")
        self.assertNotEqual(first, second)
        self.assertNotIn("S3cretPass!", first)
        self.assertTrue(verify_password(first, "S3cretPass!"))
        self.assertFalse(verify_password(first, "wrong-password"))


if __name__ == "__main__":
    unittest.main()
