
import sqlite3

from argon2 import PasswordHasher
from argon2.exceptions import (
    VerificationError,
    InvalidHashError
)
from database.db import get_connection, init_db


ph = PasswordHasher()


def hash_password(password):
    return ph.hash(password)


def verify_password(password, password_hash):
    try:
        return ph.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def register_user(username, password):
    username = username.strip().lower()

    if not 3 <= len(username) <= 32:
        return False, "Username must be 3-32 characters."

    if not username.isalnum():
        return False, "Username must contain only letters and numbers."

    if not 8 <= len(password) <= 128:
        return False, "Password must be 8-128 characters."

    init_db()
    password_hash = hash_password(password)

    conn = get_connection()

    try:
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash)
        )
        conn.commit()

        return True, "Registration successful!"

    except sqlite3.IntegrityError:
        return False, "Username already exists."

    finally:
        conn.close()


def login_user(username, password):
    username = username.strip().lower()

    if not 3 <= len(username) <= 32 or not username.isalnum():
        return False, "Invalid username or password."

    if not 8 <= len(password) <= 128:
        return False, "Invalid username or password."

    init_db()
    conn = get_connection()

    try:
        user = conn.execute(
            "SELECT password_hash FROM users WHERE username = ?",
            (username,)
        ).fetchone()

    finally:
        conn.close()

    if user is None:
        return False, "Invalid username or password."

    stored_hash = user[0]

    if verify_password(password, stored_hash):
        return True, "Login successful!"

    return False, "Invalid username or password."
