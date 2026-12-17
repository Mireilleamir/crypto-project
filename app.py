"""Launcher for the Secure Communication Suite.

    python app.py                                menu (asks for the address and port)
    python app.py server [--host H] [--port P]   start the server
    python app.py client [--host H] [--port P]   connect to a server
    python app.py create-user [name]
    python app.py test
"""
import argparse
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)                    # server_key.pem and known_server.txt always live in the project folder
sys.path.insert(0, str(ROOT))

DEFAULT_HOST = "127.0.0.1"        # only suggestions: the address and port are chosen when you run it
DEFAULT_PORT = 1337


def start_server(host, port):
    from network import server
    server.main(host, port)


def start_client(host, port):
    from network import client
    client.main(host, port)


def add_user(name=None):
    import create_user
    sys.argv = ["create_user.py"] + ([name] if name else [])
    create_user.main()


def run_tests():
    tests_dir = str(ROOT / "tests")
    suite = unittest.defaultTestLoader.discover(tests_dir, top_level_dir=tests_dir)
    unittest.TextTestRunner(verbosity=1).run(suite)


def port_number(text):
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{text}' is not a number")
    if not 1 <= value <= 65535:
        raise argparse.ArgumentTypeError("the port must be between 1 and 65535")
    return value


def run(action, *args):
    """Run one action; Ctrl+C or an abort message returns to the caller instead of a traceback."""
    try:
        action(*args)
    except KeyboardInterrupt:
        print("\nStopped.")
    except SystemExit as e:
        if e.code not in (None, 0):
            print(e.code)


def ask_address(label):
    host = input(f"{label} [{DEFAULT_HOST}]: ").strip() or DEFAULT_HOST
    while True:
        text = input(f"Port [{DEFAULT_PORT}]: ").strip() or str(DEFAULT_PORT)
        try:
            return host, port_number(text)
        except argparse.ArgumentTypeError as e:
            print(f"Invalid port: {e}")


def menu_server():
    host, port = ask_address("Address to listen on (0.0.0.0 = all network interfaces)")
    run(start_server, host, port)


def menu_client():
    host, port = ask_address("Server address")
    run(start_client, host, port)


def menu_user():
    run(add_user)


def menu_tests():
    run(run_tests)


MENU = [
    ("1", "Start the server", menu_server),
    ("2", "Start a client", menu_client),
    ("3", "Create a user", menu_user),
    ("4", "Run the tests", menu_tests),
    ("5", "Quit", None),
]


def build_parser():
    parser = argparse.ArgumentParser(prog="app.py", description="Secure Communication Suite launcher")
    sub = parser.add_subparsers(dest="command")
    server = sub.add_parser("server", help="start the server")
    server.add_argument("--host", default=DEFAULT_HOST,
                        help=f"address to listen on (default {DEFAULT_HOST}; 0.0.0.0 accepts other computers)")
    server.add_argument("--port", type=port_number, default=DEFAULT_PORT, help=f"port (default {DEFAULT_PORT})")
    client = sub.add_parser("client", help="connect to a server")
    client.add_argument("--host", default=DEFAULT_HOST, help=f"server address (default {DEFAULT_HOST})")
    client.add_argument("--port", type=port_number, default=DEFAULT_PORT, help=f"server port (default {DEFAULT_PORT})")
    user = sub.add_parser("create-user", help="create a user account")
    user.add_argument("name", nargs="?", help="username (asked for if left out)")
    sub.add_parser("test", help="run the unit tests")
    return parser


def main():
    args = build_parser().parse_args()
    if args.command == "server":
        run(start_server, args.host, args.port)
    elif args.command == "client":
        run(start_client, args.host, args.port)
    elif args.command == "create-user":
        run(add_user, args.name)
    elif args.command == "test":
        run(run_tests)
    else:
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
                    action()
                    break
            else:
                print("Please enter a number from the menu.")


if __name__ == "__main__":
    main()
