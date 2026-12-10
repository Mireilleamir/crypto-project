import json
import threading
from pathlib import Path


DB_PATH = Path(__file__).resolve().parent / "users.json"

db_lock = threading.RLock()


def initialize_db():
    with db_lock:
        if not DB_PATH.exists():
            save_users({})


def load_users():
    with db_lock:
        initialize_db()

        with open(DB_PATH, "r", encoding="utf-8") as file:
            return json.load(file)


def save_users(users):
    with db_lock:
        temp_path = DB_PATH.with_suffix(".json.tmp")

        with open(temp_path, "w", encoding="utf-8") as file:
            json.dump(users, file, indent=4)

        temp_path.replace(DB_PATH)


def user_exists(username):
    users = load_users()
    return username in users


def add_user(username, password_hash):
    with db_lock:
        users = load_users()

        if username in users:
            return False

        users[username] = {
            "password_hash": password_hash
        }

        save_users(users)
        return True


def get_user(username):
    users = load_users()
    return users.get(username)


def get_password_hash(username):
    user = get_user(username)

    if user is None:
        return None

    return user["password_hash"]