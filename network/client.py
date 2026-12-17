import os
import sys
import socket
import threading
import time
import getpass

if __package__ in (None, ""):   # run as "python network/client.py": make the project root importable
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Crypto.Random import get_random_bytes

from network.net import send, recv
from security.rsa_module import wrap, fingerprint
from network.session import Session

HOST, PORT = "127.0.0.1", 1337
KNOWN_SERVER = "known_server.txt"


def check_fingerprint(pub_bytes):
    """Trust on first use: remember the server's key, refuse if it ever changes."""
    fp = fingerprint(pub_bytes)
    if os.path.exists(KNOWN_SERVER):
        with open(KNOWN_SERVER) as f:
            saved = f.read().strip()
        if saved != fp:
            raise SystemExit("WARNING: server key CHANGED. Possible attack. Aborting.")
    else:
        print(f"First connection. Server key fingerprint:\n  {fp}")
        if input("Trust this server? (y/n): ").strip().lower() != "y":
            raise SystemExit("Aborted.")
        with open(KNOWN_SERVER, "w") as f:
            f.write(fp)

def receive_loop(sock, session):
    """Runs in a background thread: print everything the server sends."""
    while True:
        try:
            text = session.unseal(recv(sock)).decode()
        except (ConnectionError, OSError):
            print("\n[connection closed]")
            return
        except ValueError as e:            # bad MAC, replay, bad padding, bad UTF-8
            print(f"\n[!] Rejected packet from server: {e}")
            sock.close()
            return
        print(f"\r{text}\n> ", end="", flush=True)

def handshake(sock):
    pub = recv(sock)                                
    check_fingerprint(pub)                          
    des_key = get_random_bytes(8)                   
    mac_key = get_random_bytes(16)
    send(sock, wrap(pub, des_key + mac_key))        
    session = Session(des_key, mac_key, b"C")       
    try:
        hello = session.unseal(recv(sock))          
    except (ValueError, ConnectionError):
        raise SystemExit("Server failed to prove its identity.")
    if hello != b"HELLO":
        raise SystemExit("Unexpected reply from server.")
    return session


def login(sock, session):
    """Ask for credentials and send LOGIN. The server allows 3 tries."""
    for _ in range(3):
        username = input("Username: ").strip()
        password = getpass.getpass("Password: ")
        send(sock, session.seal(f"LOGIN {username} {password}".encode()))
        reply = session.unseal(recv(sock)).decode()
        print(reply)
        if reply.startswith("OK"):
            return True
    return False


def main():
    sock = socket.create_connection((HOST, PORT))
    try:
        session = handshake(sock)
        print("Secure channel established.")
        if not login(sock, session):
            print("Login failed.")
            return
        # Start the receiver only now: until here, main() reads the replies itself.
        threading.Thread(target=receive_loop, args=(sock, session), daemon=True).start()
        print("Commands: LIST | VIEW <user> | MSG <user> <text> | QUIT")
        while True:
            line = input("> ").strip()
            if not line:
                continue
            if len(line) > 1000:
                print("Command too long.")
                continue
            send(sock, session.seal(line.encode()))
            if line.split()[0].upper() == "QUIT":
                time.sleep(0.5)             # let the receiver print the server's reply
                break
    except (EOFError, KeyboardInterrupt):
        print()
    except (ConnectionError, OSError, ValueError) as e:
        print(f"[!] {e}")
    finally:
        sock.close()


if __name__ == "__main__":
    main()