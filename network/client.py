import os
import sys
import socket
import threading
from network.net import recv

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


def main():
    sock = socket.create_connection((HOST, PORT))
    session = handshake(sock)
    print("Secure channel established.")
    sock.close()


if __name__ == "__main__":
    main()