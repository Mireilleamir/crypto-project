import os
import sys
import socket
import threading
import getpass

if __package__ in (None, ""):   # run as "python network/server.py": make the project root importable
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from network.net import send, recv
from security.rsa_module import load_or_create_server_key, unwrap
from network.session import Session

HOST, PORT = "127.0.0.1", 1337

def handshake(conn, server_key):
    send(conn, server_key.public_key().export_key())
    keys = unwrap(server_key, recv(conn))
    if len(keys) != 24:
        raise ValueError("bad key material")
    session = Session(keys[:8], keys[8:], b"S")
    send(conn, session.seal(b"HELLO"))
    return session

def handle_client(conn, addr, server_key):
    try:
        session = handshake(conn, server_key)
        print(f"[+] handshake complete with {addr}")
    except Exception as e:
        print(f"[!] {addr}: {e}")
    finally:
        conn.close()

def main():
    passphrase = ""
    while not passphrase:
        passphrase = getpass.getpass("Server key passphrase: ")
        if not passphrase:
            print("Passphrase cannot be empty.")
    server_key = load_or_create_server_key("server_key.pem", passphrase)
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