import os
import re
import sys
import socket
import threading
import getpass

if __package__ in (None, ""):   
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from network.net import send, recv
from security.rsa_module import load_or_create_server_key, unwrap
from security import authentication
from database import db
from network.session import Session

HOST, PORT = "127.0.0.1", 1337

MAX_LINE = 1024            # longest command we accept
MAX_LOGIN_TRIES = 3        # wrong passwords allowed per connection
IDLE_TIMEOUT = 600         # drop a client that is silent for this many seconds
USERNAME_RE = re.compile(r"[a-z0-9_]{3,32}")

online = {}                       # username -> Session of every logged-in client
online_lock = threading.Lock()    # many client threads read and write this dict

def handshake(conn, server_key):
    send(conn, server_key.public_key().export_key())
    keys = unwrap(server_key, recv(conn))
    if len(keys) != 24:
        raise ValueError("bad key material")
    session = Session(keys[:8], keys[8:], b"S")
    send(conn, session.seal(b"HELLO"))
    return session

def send_to(session, text):
    """Seal and send one message to a client. Safe to call from any thread:
    the lock keeps two threads from using the same sequence number."""
    with session.send_lock:
        send(session.conn, session.seal(text.encode("utf-8")))


# ------------------------------------------------------------------ commands
# Each handler takes (session, args) and returns the reply text.

def cmd_login(session, args):
    if session.user is not None:
        return "ERR already logged in"
    username, _, password = args.partition(" ")
    username = username.lower()
    logged_in = False
    if USERNAME_RE.fullmatch(username) and password:
        logged_in, _ = authentication.login_user(username, password)
    if logged_in:
        with online_lock:
            if username in online:
                return "ERR already logged in elsewhere"
            online[username] = session
        session.user = username
        print(f"[+] {session.conn.getpeername()} logged in as {username}")
        return f"OK welcome {username}"
    session.failed_logins += 1
    if session.failed_logins >= MAX_LOGIN_TRIES:
        session.close_after = True
        return "ERR too many failed attempts"
    return "ERR login failed"                 # same message for every kind of failure


def cmd_list(session, args):
    with online_lock:
        names_online = set(online)
    names = sorted(db.load_users())
    if not names:
        return "OK no users"
    return "OK " + ", ".join(f"{n} (online)" if n in names_online else n for n in names)


def cmd_view(session, args):
    target = args.strip().lower()
    if not USERNAME_RE.fullmatch(target):
        return "ERR usage: VIEW <username>"
    if not db.user_exists(target):
        return "ERR no such user"
    with online_lock:
        status = "online" if target in online else "offline"
    return f"OK user={target} status={status}"     # never include the password hash


def cmd_msg(session, args):
    target, _, text = args.strip().partition(" ")
    target, text = target.lower(), text.strip()
    if not USERNAME_RE.fullmatch(target) or not text:
        return "ERR usage: MSG <username> <text>"
    with online_lock:
        dest = online.get(target)
    if dest is None:
        return f"ERR {target} is not online"
    try:
        # The sender's name comes from the session, never from what the client typed.
        send_to(dest, f"MSG {session.user} {text}")
    except OSError:
        return "ERR delivery failed"
    return "OK sent"


HANDLERS = {"LOGIN": cmd_login, "LIST": cmd_list, "VIEW": cmd_view, "MSG": cmd_msg}


def command_loop(conn, session):
    while True:
        line = session.unseal(recv(conn)).decode("utf-8")   # bad MAC / replay raises ValueError
        if len(line) > MAX_LINE:
            raise ValueError("command too long")
        cmd, _, args = line.partition(" ")
        cmd = cmd.upper()

        if not line.isprintable():                      # blocks newlines that could fake a message
            reply = "ERR invalid characters"
        elif cmd == "QUIT":
            send_to(session, "OK bye")
            return
        elif session.user is None and cmd != "LOGIN":
            reply = "ERR please log in first"
        else:
            handler = HANDLERS.get(cmd)
            if handler is None:
                reply = "ERR unknown command"
            else:
                try:
                    reply = handler(session, args)
                except Exception as e:                  # log details here, tell the client nothing
                    print(f"[!] handler error in {cmd}: {e!r}")
                    reply = "ERR internal error"

        send_to(session, reply)
        if session.close_after:
            return

def handle_client(conn, addr, server_key):
    session = None
    try:
        conn.settimeout(IDLE_TIMEOUT)
        session = handshake(conn, server_key)
        session.conn = conn                             # so other threads can reach this client
        session.send_lock = threading.Lock()
        session.failed_logins = 0
        session.close_after = False
        print(f"[+] handshake complete with {addr}")
        command_loop(conn, session)
    except (ConnectionError, TimeoutError):             
        print(f"[-] {addr}: disconnected")
    except ValueError as e:                            
        print(f"[!] {addr}: rejected: {e}")
    except Exception as e:
        print(f"[!] {addr}: {e}")
    finally:
        if session is not None and session.user:
            with online_lock:
                if online.get(session.user) is session:     # remove only our own entry
                    del online[session.user]
            print(f"[-] {session.user} logged out")
        conn.close()

def main():
    passphrase = ""
    while not passphrase:
        passphrase = getpass.getpass("Server key passphrase: ")
        if not passphrase:
            print("Passphrase cannot be empty.")
    server_key = load_or_create_server_key("server_key.pem", passphrase)
    db.initialize_db()
    with socket.socket() as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen()
        print(f"Listening on {HOST}:{PORT}")
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=handle_client,
                             args=(conn, addr, server_key), daemon=True).start()

if __name__ == "__main__":
    main()