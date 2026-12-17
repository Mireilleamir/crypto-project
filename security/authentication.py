import hashlib
import hmac
import os
import threading
import time

from database import db

ITERATIONS = 600_000      # PBKDF2 cost: slow on purpose, so password guessing is expensive
MAX_FAILURES = 5          # wrong passwords before the account is locked
LOCK_SECONDS = 60         # how long the lock lasts

_failures = {}            # username -> number of recent failed logins
_locked_until = {}        # username -> time when the lock ends
_state_lock = threading.Lock()


def hash_password(password, salt=None, iterations=ITERATIONS):
    """Return 'pbkdf2_sha256$iterations$salt$hash' (salt and hash in hex)."""
    salt = salt if salt is not None else os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    """Recompute the hash with the stored salt and compare in constant time."""
    try:
        scheme, iterations, salt_hex, hash_hex = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        salt, expected = bytes.fromhex(salt_hex), bytes.fromhex(hash_hex)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iterations))
    except ValueError:
        return False
    return hmac.compare_digest(actual, expected)


# Used for unknown usernames, so a missing user costs the same time as a wrong password.
_DUMMY_HASH = hash_password("not-a-real-password")


def register(username, password):
    """Create a user. Returns False if the username is already taken."""
    return db.add_user(username, hash_password(password))


def login(username, password):
    """True only for a correct password on an account that isn't locked."""
    with _state_lock:
        if _locked_until.get(username, 0) > time.time():
            return False

    stored = db.get_password_hash(username)
    matches = verify_password(password, stored if stored is not None else _DUMMY_HASH)
    ok = matches and stored is not None

    with _state_lock:
        if ok:
            _failures.pop(username, None)
        elif stored is not None:                 # only count failures for real accounts
            _failures[username] = _failures.get(username, 0) + 1
            if _failures[username] >= MAX_FAILURES:
                _locked_until[username] = time.time() + LOCK_SECONDS
                _failures[username] = 0
    return ok
