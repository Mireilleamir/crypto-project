import json
import threading
import uuid

from pathlib import Path
from datetime import datetime, timezone


CHAT_DB_PATH = (
    Path(__file__).resolve().parent / "chat_history.json"
)

chat_lock = threading.RLock()


def initialize_chat_db():

    with chat_lock:

        if not CHAT_DB_PATH.exists():
            save_messages([])


def load_messages():

    with chat_lock:

        initialize_chat_db()

        with open(CHAT_DB_PATH, "r", encoding="utf-8") as file:
            return json.load(file)


def save_messages(messages):

    with chat_lock:

        temp_path = CHAT_DB_PATH.with_suffix(".json.tmp")

        try:
            with open(temp_path, "w", encoding="utf-8") as file:

                json.dump(
                    messages,
                    file,
                    indent=4,
                    ensure_ascii=False
                )

            temp_path.replace(CHAT_DB_PATH)

        finally:
            if temp_path.exists():
                temp_path.unlink()


def add_message(sender, receiver, message, timestamp=None):

    with chat_lock:

        messages = load_messages()

        new_message = {
            "message_id": str(uuid.uuid4()),
            "sender": sender,
            "receiver": receiver,
            "message": message,
            "timestamp": timestamp or datetime.now(
                timezone.utc
            ).isoformat()
        }

        messages.append(new_message)

        save_messages(messages)

        return new_message


def get_chat_history(user1, user2):

    messages = load_messages()

    return [
        msg for msg in messages
        if (
            msg["sender"] == user1
            and msg["receiver"] == user2
        ) or (
            msg["sender"] == user2
            and msg["receiver"] == user1
        )
    ]


def get_user_messages(username):

    messages = load_messages()

    return [
        msg for msg in messages
        if msg["sender"] == username
        or msg["receiver"] == username
    ]


def get_conversations(username):

    conversations = set()

    for msg in get_user_messages(username):

        if msg["sender"] == username:
            conversations.add(msg["receiver"])

        else:
            conversations.add(msg["sender"])

    return sorted(conversations)


if __name__ == "__main__":

    initialize_chat_db()

    print("Chat database initialized successfully.")
