"""Create a user account:  python create_user.py [username]"""
import getpass
import re
import sys

from database import db
from security import authentication

USERNAME_RE = re.compile(r"[a-z0-9_]{3,32}")


def main():
    username = (sys.argv[1] if len(sys.argv) > 1 else input("Username: ")).strip().lower()
    if not USERNAME_RE.fullmatch(username):
        sys.exit("Username must be 3-32 characters: lowercase letters, digits, underscore.")
    password = getpass.getpass("Password: ")
    if len(password) < 8:
        sys.exit("Password must be at least 8 characters.")
    if getpass.getpass("Repeat password: ") != password:
        sys.exit("Passwords do not match.")
    created, message = authentication.register_user(username, password)
    if created:
        print(f"User '{username}' created.")
    else:
        sys.exit(message)


if __name__ == "__main__":
    main()
