import re
import json
import logging

from argon2 import PasswordHasher
from argon2.low_level import Type
from argon2.exceptions import (
    VerifyMismatchError,
    VerificationError,
    InvalidHashError
)

from database import db


logger = logging.getLogger(__name__)


password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID
)


# ==========================================
# PASSWORD HASHING
# ==========================================

def hash_password(password):
    return password_hasher.hash(password)


# ==========================================
# PASSWORD VERIFICATION
# ==========================================

def verify_password(password, password_hash):

    try:
        return password_hasher.verify(
            password_hash,
            password
        )

    except (
        VerifyMismatchError,
        VerificationError,
        InvalidHashError,
        TypeError
    ):
        return False


# ==========================================
# USERNAME NORMALIZATION
# ==========================================

def normalize_username(username):

    if not isinstance(username, str):
        return ""

    return username.strip().lower()


# ==========================================
# USERNAME VALIDATION
# ==========================================

def validate_username(username):

    if not isinstance(username, str):
        return False

    return bool(
        re.fullmatch(r"[a-zA-Z0-9_]{3,30}", username)
    )


# ==========================================
# PASSWORD VALIDATION
# ==========================================

def validate_password(password):

    return (
        isinstance(password, str)
        and 8 <= len(password) <= 128
    )


# ==========================================
# USER REGISTRATION
# ==========================================

def register_user(username, password):

    username = normalize_username(username)

    if not validate_username(username):
        return False, (
            "Username must contain 3-30 letters, "
            "numbers or underscores."
        )

    if not validate_password(password):
        return False, (
            "Password must contain 8-128 characters."
        )

    try:

        if db.user_exists(username):
            return False, "Username already exists."

        password_hash = hash_password(password)

        # Duplicate check inside add_user is atomic
        success = db.add_user(
            username,
            password_hash
        )

        if not success:
            return False, "Username already exists."

        return True, "Registration successful."

    except (OSError, ValueError, TypeError, KeyError):

        logger.exception("Registration database failure")

        return False, "Registration failed."


# ==========================================
# USER LOGIN
# ==========================================

def login_user(username, password):

    username = normalize_username(username)

    invalid_message = "Invalid username or password."

    if not validate_username(username):
        return False, invalid_message

    if not validate_password(password):
        return False, invalid_message

    try:

        password_hash = db.get_password_hash(username)

        if not password_hash:
            return False, invalid_message

        if not verify_password(
            password,
            password_hash
        ):
            return False, invalid_message

        return True, "Login successful."

    except (OSError, ValueError, TypeError, KeyError):

        logger.exception("Authentication database failure")

        return False, "Authentication failed."

# ==========================================
# NETWORK AUTHENTICATION COMPATIBILITY
# ==========================================

def register(username, password):
    success, _ = register_user(username, password)
    return success


def login(username, password):
    success, _ = login_user(username, password)
    return success

