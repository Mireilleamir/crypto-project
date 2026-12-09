import os
import sys
import socket
import threading
import getpass

if __package__ in (None, ""):   
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from network.net import send, recv
from security.rsa_module import load_or_create_server_key, unwrap
from network.session import Session

HANDLERS = {}        # commands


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


def command_loop(conn, session):
    while True:
        line = session.unseal(recv(conn)).decode()      
        cmd, _, args = line.partition(" ")              
        cmd = cmd.upper()
        if cmd == "QUIT":
            send(conn, session.seal(b"OK bye"))
            return
        handler = HANDLERS.get(cmd)
        reply = handler(session, args) if handler else "ERR unknown command"
        send(conn, session.seal(reply.encode()))        

def handle_client(conn, addr, server_key):
    try:
        session = handshake(conn, server_key)
        print(f"[+] handshake complete with {addr}")
        command_loop(conn, session)                     
    except (ConnectionError, TimeoutError):             
        print(f"[-] {addr}: disconnected")
    except ValueError as e:                            
        print(f"[!] {addr}: rejected: {e}")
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