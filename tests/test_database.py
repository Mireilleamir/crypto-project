import unittest
import tempfile
from pathlib import Path

from database import db


class TestDatabase(unittest.TestCase):

    def setUp(self):
        self.original_path = db.DB_PATH
        self.temp_dir = tempfile.TemporaryDirectory()

        db.DB_PATH = Path(self.temp_dir.name) / "users.json"
        db.initialize_db()

    def tearDown(self):
        db.DB_PATH = self.original_path
        self.temp_dir.cleanup()

    def test_initialize_database(self):
        self.assertTrue(db.DB_PATH.exists())
        self.assertEqual(db.load_users(), {})

    def test_add_user(self):
        result = db.add_user("mira", "test_hash")
        self.assertTrue(result)

    def test_duplicate_user(self):
        db.add_user("mira", "original_hash")

        result = db.add_user("mira", "new_hash")

        self.assertFalse(result)
        self.assertEqual(
            db.get_password_hash("mira"),
            "original_hash"
        )

    def test_user_exists(self):
        db.add_user("mira", "test_hash")

        self.assertTrue(db.user_exists("mira"))
        self.assertFalse(db.user_exists("unknown"))

    def test_get_user(self):
        db.add_user("mira", "test_hash")

        self.assertEqual(
            db.get_user("mira"),
            {"password_hash": "test_hash"}
        )

    def test_get_password_hash(self):
        db.add_user("mira", "test_hash")

        self.assertEqual(
            db.get_password_hash("mira"),
            "test_hash"
        )

    def test_nonexistent_user(self):
        self.assertIsNone(db.get_user("unknown"))
        self.assertIsNone(
            db.get_password_hash("unknown")
        )

    def test_multiple_users(self):
        db.add_user("mira", "hash1")
        db.add_user("omar", "hash2")
        db.add_user("farah", "hash3")
        db.add_user("jana", "hash4")

        self.assertEqual(len(db.load_users()), 4)

    def test_persistence(self):
        db.add_user("mira", "test_hash")

        db.initialize_db()

        self.assertEqual(
            db.get_password_hash("mira"),
            "test_hash"
        )


if __name__ == "__main__":
    unittest.main()