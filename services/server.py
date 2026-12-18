import os
import socket
import threading
from getpass import getpass

from suite import key_management, public_key
from suite.authentication import UserStore
from suite.errors import CryptoError
from suite.file_transfer import D, E, F, FileReceiver, T, send_text
from suite.secure_channel import server_handshake

HOST = "0.0.0.0"
PORT = 5000
DATA = "data"
clients: dict = {}
lock = threading.Lock()


def load_or_create_server_keys():
    priv_path = os.path.join(DATA, "server_priv.bin")
    pub_path = os.path.join(DATA, "server_pub.pem")
    pw = getpass("Server key password: ")
    if os.path.exists(priv_path):
        return key_management.load_private_key(priv_path, pw)
    priv, pub = public_key.generate_keypair()
    key_management.save_private_key(priv_path, priv, pw)
    key_management.save_public_key(pub_path, pub)
    return priv


def broadcast(sender: str, text: str) -> None:
    msg = f"{sender}: {text}".encode()
    with lock:
        targets = [(n, ch) for n, ch in clients.items() if n != sender]
    for _, ch in targets:
        try:
            ch.send(T + msg)
        except (OSError, CryptoError):
            pass


def handle(conn, addr, priv, store):
    username = None
    receiver = None
    joined = False
    conn.settimeout(30)
    try:
        channel, username = server_handshake(conn, priv, store)
        conn.settimeout(None)
        receiver = FileReceiver(os.path.join(DATA, "received", username))
        with lock:
            if username not in clients:
                clients[username] = channel
                joined = True
        if not joined:
            send_text(channel, "server: this user is already logged in")
            print(f"[-] {addr} rejected: {username} is already logged in")
            return
        print(f"[+] {username} connected from {addr}")
        broadcast("server", f"{username} joined")
        while True:
            msg = channel.recv()
            kind, body = msg[:1], msg[1:]
            if kind == T:
                broadcast(username, body.decode())
            elif kind == F:
                receiver.begin(body)
            elif kind == D:
                receiver.chunk(body)
            elif kind == E:
                ok, name = receiver.finish()
                send_text(
                    channel,
                    f"server: {name} received, SHA-256 verified" if ok
                    else f"server: {name} REJECTED (integrity check failed)",
                )
    except (CryptoError, OSError, UnicodeDecodeError) as e:
        print(f"[-] {addr} closed: {e}")
    finally:
        if receiver:
            receiver.abort()  # deletes any partial upload
        if joined:
            with lock:
                clients.pop(username, None)
            broadcast("server", f"{username} left")
        conn.close()


def main():
    os.makedirs(DATA, exist_ok=True)
    priv = load_or_create_server_keys()
    store = UserStore(os.path.join(DATA, "users.db"))
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()
    print(f"Listening on {PORT}")
    while True:
        conn, addr = server.accept()
        threading.Thread(
            target=handle, args=(conn, addr, priv, store), daemon=True
        ).start()


if __name__ == "__main__":
    main()