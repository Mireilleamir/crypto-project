from database import db
from database import chat_db
from security.authentication import register_user


USERS = [
    ("mira", "Mira@2026"),
    ("omar", "Omar@2026"),
    ("farah", "Farah@2026"),
    ("jana", "Jana@2026")
]


MESSAGES = [

    # Mira and Omar
    ("mira", "omar", "Hey Omar, 3amel eh?",
     "2026-12-16T10:00:00+02:00"),

    ("omar", "mira", "hii, ana kwayes enty eh denya",
     "2026-12-16T10:01:00+02:00"),

    ("mira", "omar", "kwayesa, yalla salam",
     "2026-12-16T10:02:00+02:00"),

    ("omar", "mira", "bye",
     "2026-12-16T10:03:00+02:00"),


    # Mira and Farah
    ("farah", "mira", "Hey Mira wahashteeny",
     "2026-12-16T11:00:00+02:00"),

    ("mira", "farah", "wenty yaalby",
     "2026-12-16T11:01:00+02:00"),

    ("farah", "mira", "yalla nokhrog tb",
     "2026-12-16T11:02:00+02:00"),

    ("mira", "farah", "gayalek",
     "2026-12-16T11:03:00+02:00"),


    # Mira and Jana
    ("jana", "mira", "yenfa3 agy akhrog maako",
     "2026-12-16T12:00:00+02:00"),

    ("mira", "jana", "la",
     "2026-12-16T12:01:00+02:00"),

    ("jana", "mira", "yohh tyb",
     "2026-12-16T12:02:00+02:00"),

    ("mira", "jana", "khalas taaly",
     "2026-12-16T12:03:00+02:00"),


    # Omar and Farah
    ("omar", "farah", "hi farah",
     "2026-12-16T13:00:00+02:00"),

    ("farah", "omar", "hi ya omar",
     "2026-12-16T13:01:00+02:00"),

    ("omar", "farah", "la khalas bye",
     "2026-12-16T13:02:00+02:00"),

    ("farah", "omar", "ok bye",
     "2026-12-16T13:03:00+02:00"),


    # Omar and Jana
    ("omar", "jana", "hi jana",
     "2026-12-16T14:00:00+02:00"),

    ("jana", "omar", "la bye",
     "2026-12-16T14:01:00+02:00"),

    ("omar", "jana", "eshta",
     "2026-12-16T14:02:00+02:00"),


    # Farah and Jana
    ("farah", "jana", "yalla nenzel nakol",
     "2026-12-16T15:00:00+02:00"),

    ("jana", "farah", "yalla ana gaa3ana awy",
     "2026-12-16T15:01:00+02:00"),

    ("farah", "jana", "tamam 5 minutes w akoon 3andek",
     "2026-12-16T15:02:00+02:00")
]


def seed_users():

    db.initialize_db()

    print("\n===== CREATING DEMO USERS =====")

    for username, password in USERS:

        if db.user_exists(username):

            print(f"[SKIPPED] {username} already exists")
            continue

        success, message = register_user(username, password)

        if success:
            print(f"[CREATED] {username}")
        else:
            print(f"[FAILED] {username}: {message}")


def seed_messages():

    chat_db.initialize_chat_db()

    print("\n===== CREATING CHAT HISTORY =====")

    existing = {
        (
            msg["sender"],
            msg["receiver"],
            msg["message"],
            msg["timestamp"]
        )
        for msg in chat_db.load_messages()
    }

    added = 0

    for sender, receiver, message, timestamp in MESSAGES:

        if not db.user_exists(sender) or not db.user_exists(receiver):
            print(f"[SKIPPED] Missing user: {sender} or {receiver}")
            continue

        record = (sender, receiver, message, timestamp)

        if record in existing:
            continue

        chat_db.add_message(
            sender,
            receiver,
            message,
            timestamp
        )

        existing.add(record)
        added += 1

    print(f"New messages added: {added}")


def main():

    print("=" * 50)
    print("SECURE COMMUNICATION SUITE - DEMO DATA")
    print("=" * 50)

    seed_users()
    seed_messages()

    print("\n===== DATABASE SUMMARY =====")

    print(f"Total users: {len(db.load_users())}")
    print(f"Total messages: {len(chat_db.load_messages())}")


if __name__ == "__main__":
    main()
