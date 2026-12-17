"""Launcher for the Secure Communication Suite.

    python app.py                  show a menu
    python app.py server           start the server
    python app.py client           start a client
    python app.py create-user [name]
    python app.py test             run the unit tests
"""
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)                    # server_key.pem and known_server.txt always live in the project folder
sys.path.insert(0, str(ROOT))


def start_server():
    from network import server
    server.main()


def start_client():
    from network import client
    client.main()


def add_user(name=None):
    import create_user
    sys.argv = ["create_user.py"] + ([name] if name else [])
    create_user.main()


def run_tests():
    tests_dir = str(ROOT / "tests")
    suite = unittest.defaultTestLoader.discover(tests_dir, top_level_dir=tests_dir)
    unittest.TextTestRunner(verbosity=1).run(suite)


COMMANDS = {
    "server": start_server,
    "client": start_client,
    "create-user": add_user,
    "test": run_tests,
}

MENU = [
    ("1", "Start the server", start_server),
    ("2", "Start a client", start_client),
    ("3", "Create a user", add_user),
    ("4", "Run the tests", run_tests),
    ("5", "Quit", None),
]


def run(action, *args):
    """Run one action; Ctrl+C or an abort message returns to the caller instead of a traceback."""
    try:
        action(*args)
    except KeyboardInterrupt:
        print("\nStopped.")
    except SystemExit as e:
        if e.code not in (None, 0):
            print(e.code)


def main():
    if len(sys.argv) > 1:
        name = sys.argv[1].lower()
        action = COMMANDS.get(name)
        if action is None:
            sys.exit(f"Unknown command '{name}'. Use: {', '.join(COMMANDS)}")
        run(action, *(sys.argv[2:3] if name == "create-user" else []))
        return

    while True:
        print("\n=== Secure Communication Suite ===")
        for key, label, _ in MENU:
            print(f"  {key}. {label}")
        try:
            choice = input("Choose: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        for key, _, action in MENU:
            if choice == key:
                if action is None:
                    return
                run(action)
                break
        else:
            print("Please enter a number from the menu.")


if __name__ == "__main__":
    main()
