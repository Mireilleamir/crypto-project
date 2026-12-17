import unittest
import tempfile
import json
from pathlib import Path

from concurrent.futures import ThreadPoolExecutor

from database import db

from security.authentication import (
    hash_password,
    verify_password,
    register_user,
    login_user,
    validate_username,
    validate_password
)


class TestAuthentication(unittest.TestCase):

    def setUp(self):

        self.original_path = db.DB_PATH

        self.temp_dir = tempfile.TemporaryDirectory()

        db.DB_PATH = (
            Path(self.temp_dir.name) / "users.json"
        )

        db.initialize_db()

    def tearDown(self):

        db.DB_PATH = self.original_path

        self.temp_dir.cleanup()


    # AUTH-01: Password hashing
    def test_password_hashing(self):

        password = "SecurePassword123"

        hashed = hash_password(password)

        self.assertNotEqual(password, hashed)

        self.assertTrue(
            hashed.startswith("$argon2id$")
        )


    # AUTH-02: Random password salts
    def test_random_salt(self):

        password = "SecurePassword123"

        hash1 = hash_password(password)

        hash2 = hash_password(password)

        self.assertNotEqual(hash1, hash2)


    # AUTH-03: Correct password verification
    def test_correct_password_verification(self):

        password = "SecurePassword123"

        hashed = hash_password(password)

        self.assertTrue(
            verify_password(password, hashed)
        )


    # AUTH-04: Incorrect password verification
    def test_incorrect_password_verification(self):

        hashed = hash_password("CorrectPassword123")

        self.assertFalse(
            verify_password("WrongPassword123", hashed)
        )


    # AUTH-05: Successful registration
    def test_successful_registration(self):

        success, message = register_user(
            "mira",
            "SecurePassword123"
        )

        self.assertTrue(success)

        self.assertTrue(
            db.user_exists("mira")
        )


    # AUTH-06: Duplicate username
    def test_duplicate_username(self):

        register_user(
            "mira",
            "SecurePassword123"
        )

        success, message = register_user(
            "mira",
            "AnotherPassword123"
        )

        self.assertFalse(success)

        self.assertEqual(
            len(db.load_users()),
            1
        )


    # AUTH-07: Short password
    def test_short_password(self):

        success, message = register_user(
            "mira",
            "123"
        )

        self.assertFalse(success)

        self.assertFalse(
            db.user_exists("mira")
        )


    # AUTH-08: Invalid username
    def test_invalid_username(self):

        success, message = register_user(
            "invalid@user!",
            "SecurePassword123"
        )

        self.assertFalse(success)


    # AUTH-09: Successful login
    def test_successful_login(self):

        register_user(
            "mira",
            "SecurePassword123"
        )

        success, message = login_user(
            "mira",
            "SecurePassword123"
        )

        self.assertTrue(success)


    # AUTH-10: Incorrect login password
    def test_wrong_password(self):

        register_user(
            "mira",
            "SecurePassword123"
        )

        success, message = login_user(
            "mira",
            "WrongPassword123"
        )

        self.assertFalse(success)


    # AUTH-11: Unknown user
    def test_unknown_user(self):

        success, message = login_user(
            "unknown",
            "SecurePassword123"
        )

        self.assertFalse(success)


    # AUTH-12: Username normalization
    def test_username_normalization(self):

        success, message = register_user(
            "  MIRA  ",
            "SecurePassword123"
        )

        self.assertTrue(success)

        self.assertTrue(
            db.user_exists("mira")
        )

        success, message = login_user(
            "MIRA",
            "SecurePassword123"
        )

        self.assertTrue(success)


    # AUTH-13: No plaintext password storage
    def test_password_not_stored_as_plaintext(self):

        password = "SecurePassword123"

        register_user("mira", password)

        stored_hash = db.get_password_hash("mira")

        self.assertNotEqual(
            stored_hash,
            password
        )

        database_content = db.DB_PATH.read_text(
            encoding="utf-8"
        )

        self.assertNotIn(
            password,
            database_content
        )

        self.assertIn(
            "$argon2id$",
            database_content
        )


    # AUTH-14: Malicious username input
    def test_malicious_username(self):

        success, message = register_user(
            "' OR 1=1 --",
            "SecurePassword123"
        )

        self.assertFalse(success)

        self.assertEqual(
            db.load_users(),
            {}
        )


    # AUTH-15: JSON persistence
    def test_json_persistence(self):

        register_user(
            "mira",
            "SecurePassword123"
        )

        with open(
            db.DB_PATH,
            "r",
            encoding="utf-8"
        ) as file:

            users = json.load(file)

        self.assertIn("mira", users)

        self.assertIn(
            "password_hash",
            users["mira"]
        )


    # AUTH-16: Invalid stored hash
    def test_invalid_stored_hash(self):

        db.add_user(
            "mira",
            "invalid_password_hash"
        )

        success, message = login_user(
            "mira",
            "SecurePassword123"
        )

        self.assertFalse(success)


    # AUTH-17: Concurrent duplicate registration
    def test_concurrent_registration(self):

        def register(i):

            success, message = register_user(
                "same_user",
                f"SecurePassword{i}123"
            )

            return success

        with ThreadPoolExecutor(max_workers=4) as executor:

            results = list(
                executor.map(register, range(4))
            )

        self.assertEqual(
            results.count(True),
            1
        )

        self.assertEqual(
            results.count(False),
            3
        )

        self.assertEqual(
            len(db.load_users()),
            1
        )


    # AUTH-18: Corrupted database handling
    def test_corrupted_database(self):

        db.DB_PATH.write_text(
            "{ invalid json",
            encoding="utf-8"
        )

        success, message = login_user(
            "mira",
            "SecurePassword123"
        )

        self.assertFalse(success)

        self.assertEqual(
            db.DB_PATH.read_text(encoding="utf-8"),
            "{ invalid json"
        )


if __name__ == "__main__":

    unittest.main()
