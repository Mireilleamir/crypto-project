import json
import unittest
import tempfile
import threading

from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from database import db


class TestDatabaseSecurity(unittest.TestCase):

    def setUp(self):
        self.original_path = db.DB_PATH
        self.temp_dir = tempfile.TemporaryDirectory()
        db.DB_PATH = Path(self.temp_dir.name) / "users.json"
        db.initialize_db()

    def tearDown(self):
        db.DB_PATH = self.original_path
        self.temp_dir.cleanup()

    # DB-SEC-01: Concurrent registration
    def test_concurrent_registration(self):

        def register_user(i):
            return db.add_user(
                f"user_{i}",
                f"test_hash_{i}"
            )

        with ThreadPoolExecutor(max_workers=10) as executor:
            results = list(
                executor.map(register_user, range(50))
            )

        self.assertTrue(all(results))
        self.assertEqual(len(db.load_users()), 50)

    # DB-SEC-02: Concurrent duplicate registration
    def test_concurrent_duplicate_registration(self):

        barrier = threading.Barrier(10)

        def register_duplicate(i):
            barrier.wait(timeout=10)
            return db.add_user("same_user", f"hash_{i}")

        with ThreadPoolExecutor(max_workers=10) as executor:
            results = list(
                executor.map(register_duplicate, range(10))
            )

        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), 9)
        self.assertEqual(len(db.load_users()), 1)

    # DB-SEC-03: Missing database recovery
    def test_missing_database_recreated(self):

        db.DB_PATH.unlink()

        self.assertFalse(db.DB_PATH.exists())

        db.initialize_db()

        self.assertTrue(db.DB_PATH.exists())
        self.assertEqual(db.load_users(), {})

    # DB-SEC-04: Corrupted database detection
    def test_corrupted_database(self):

        corrupted_content = "{ invalid json"

        db.DB_PATH.write_text(
            corrupted_content,
            encoding="utf-8"
        )

        with self.assertRaises(json.JSONDecodeError):
            db.load_users()

        self.assertEqual(
            db.DB_PATH.read_text(encoding="utf-8"),
            corrupted_content
        )

    # DB-SEC-05: Existing data preservation
    def test_repeated_initialization(self):

        db.add_user("mira", "test_hash")

        for _ in range(5):
            db.initialize_db()

        self.assertEqual(
            db.get_password_hash("mira"),
            "test_hash"
        )

    # DB-SEC-06: Special characters
    def test_special_characters(self):

        username = "user_'@#$%"

        self.assertTrue(
            db.add_user(username, "test_hash")
        )

        self.assertTrue(db.user_exists(username))

        self.assertEqual(
            db.get_password_hash(username),
            "test_hash"
        )

    # DB-SEC-07: Unicode support
    def test_unicode_username(self):

        username = "\u0645\u064a\u0631\u0627"

        self.assertTrue(
            db.add_user(username, "test_hash")
        )

        self.assertEqual(
            db.get_password_hash(username),
            "test_hash"
        )

    # DB-SEC-08: Temporary file cleanup
    def test_temporary_file_cleanup(self):

        db.add_user("mira", "test_hash")

        temp_path = db.DB_PATH.with_suffix(".json.tmp")

        self.assertFalse(temp_path.exists())

    # DB-SEC-09: Simulated write failure
    def test_failed_write_preserves_database(self):

        db.add_user("mira", "original_hash")

        with patch.object(
            Path,
            "replace",
            side_effect=OSError("Simulated write failure")
        ):
            with self.assertRaises(OSError):
                db.add_user("omar", "new_hash")

        self.assertEqual(
            db.get_password_hash("mira"),
            "original_hash"
        )

        self.assertFalse(db.user_exists("omar"))

    # DB-SEC-10: Concurrent reading and writing
    def test_concurrent_read_write(self):

        db.add_user("initial_user", "initial_hash")

        def write_user(i):
            return db.add_user(
                f"user_{i}",
                f"hash_{i}"
            )

        def read_users():
            users = db.load_users()

            self.assertIsInstance(users, dict)
            self.assertIn("initial_user", users)

        with ThreadPoolExecutor(max_workers=10) as executor:

            write_tasks = [
                executor.submit(write_user, i)
                for i in range(30)
            ]

            read_tasks = [
                executor.submit(read_users)
                for _ in range(30)
            ]

            for task in write_tasks:
                self.assertTrue(task.result())

            for task in read_tasks:
                task.result()

        self.assertEqual(len(db.load_users()), 31)


if __name__ == "__main__":
    unittest.main()
