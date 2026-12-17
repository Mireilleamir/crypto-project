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
from security.key_manager import restrict_file
from security import authentication
from database import db, chat_db
from network.session import Session

HOST, PORT = "192.168.1.205", 1337

MAX_LINE = 1024            # longest command we accept
HISTORY_LIMIT = 20         # most recent messages returned by HISTORY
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
    try:
        chat_db.add_message(session.user, target, text)   # keep it for HISTORY
    except (OSError, ValueError) as e:
        print(f"[!] could not save message: {e!r}")        # delivery already worked
    return "OK sent"


def cmd_history(session, args):
    other = args.strip().lower()
    if not USERNAME_RE.fullmatch(other):
        return "ERR usage: HISTORY <username>"
    if not db.user_exists(other):
        return "ERR no such user"
    # One side of the conversation is always the logged-in user, taken from the session:
    # a client can never read a conversation it is not part of.
    msgs = chat_db.get_chat_history(session.user, other)[-HISTORY_LIMIT:]
    if not msgs:
        return f"OK no messages with {other}"
    lines = [f"OK last {len(msgs)} message(s) with {other}:"]
    for m in msgs:
        when = m["timestamp"][:16].replace("T", " ")
        lines.append(f"[{when}] {m['sender']}: {m['message']}")
    return "\n".join(lines)


HANDLERS = {"LOGIN": cmd_login, "LIST": cmd_list, "VIEW": cmd_view, "MSG": cmd_msg,
            "HISTORY": cmd_history}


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

def enable_keepalive(conn):
    """Make the OS probe idle connections, so a client that vanished (Wi-Fi drop, crash,
    laptop closed) is detected in ~1 minute and its name is freed, not after IDLE_TIMEOUT."""
    try:
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "SIO_KEEPALIVE_VALS"):            # Windows: (on, idle ms, interval ms)
            conn.ioctl(socket.SIO_KEEPALIVE_VALS, (1, 30000, 10000))
        else:                                                # Linux / macOS
            if hasattr(socket, "TCP_KEEPIDLE"):
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 30)
            if hasattr(socket, "TCP_KEEPINTVL"):
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
            if hasattr(socket, "TCP_KEEPCNT"):
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    except OSError:
        pass                                                 # keepalive is best-effort

def handle_client(conn, addr, server_key):
    session = None
    try:
        enable_keepalive(conn)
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

def main(host=HOST, port=PORT):
    passphrase = os.environ.get("SERVER_KEY_PASSPHRASE", "")    # set it to skip the prompt
    while not passphrase:
        passphrase = getpass.getpass("Server key passphrase: ")
        if not passphrase:
            print("Passphrase cannot be empty.")
    server_key = load_or_create_server_key("server_key.pem", passphrase)
    restrict_file("server_key.pem")                              # owner-only permissions
    db.initialize_db()
    chat_db.initialize_chat_db()
    with socket.socket() as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen()
        print(f"Listening on {host}:{port}")
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=handle_client,
                             args=(conn, addr, server_key), daemon=True).start()

if __name__ == "__main__":
    main()
