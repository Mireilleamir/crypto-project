
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

from security.authentication import (
    hash_password,
    verify_password,
    register_user,
    login_user
)
from database.db import get_connection, init_db


class TestAuthentication(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        db_path = Path(self.temp_dir.name) / "test.db"

        self.db_patch = patch("database.db.DB_PATH", db_path)
        self.db_patch.start()
        self.addCleanup(self.db_patch.stop)

        init_db()

    def test_password_hashing(self):
        password = "Test@123"
        hashed = hash_password(password)

        self.assertNotEqual(password, hashed)
        self.assertTrue(hashed.startswith("$argon2id$"))

    def test_random_salt(self):
        self.assertNotEqual(
            hash_password("Test@123"),
            hash_password("Test@123")
        )

    def test_password_verification(self):
        hashed = hash_password("Test@123")

        self.assertTrue(
            verify_password("Test@123", hashed)
        )
        self.assertFalse(
            verify_password("WrongPassword", hashed)
        )

    def test_successful_registration(self):
        success, _ = register_user("jana", "Test@123")
        self.assertTrue(success)

    def test_duplicate_username(self):
        register_user("jana", "Test@123")
        success, _ = register_user("jana", "Test@123")

        self.assertFalse(success)

    def test_short_password(self):
        success, _ = register_user("jana", "123")
        self.assertFalse(success)

    def test_invalid_username(self):
        success, _ = register_user("ja", "Test@123")
        self.assertFalse(success)

    def test_successful_login(self):
        register_user("jana", "Test@123")
        success, _ = login_user("jana", "Test@123")

        self.assertTrue(success)

    def test_wrong_password(self):
        register_user("jana", "Test@123")
        success, _ = login_user("jana", "WrongPassword")

        self.assertFalse(success)

    def test_unknown_user(self):
        success, _ = login_user("unknown", "Test@123")
        self.assertFalse(success)

    def test_username_normalization(self):
        register_user("jana", "Test@123")
        success, _ = login_user("JANA", "Test@123")

        self.assertTrue(success)

    def test_sql_injection(self):
        success, _ = login_user(
            "' OR 1=1 --", "Test@123"
        )
        self.assertFalse(success)

    def test_password_not_stored_as_plaintext(self):
        register_user("jana", "Test@123")

        conn = get_connection()

        try:
            stored_hash = conn.execute(
                "SELECT password_hash FROM users WHERE username = ?",
                ("jana",)
            ).fetchone()[0]

            self.assertNotEqual(stored_hash, "Test@123")
            self.assertTrue(stored_hash.startswith("$argon2id$"))

        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
