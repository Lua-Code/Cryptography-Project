import socket
import sys
import threading
from getpass import getpass

from suite import key_management
from suite.errors import CryptoError
from suite.secure_channel import client_handshake


def receiver(ch):
    try:
        while True:
            print("\r" + ch.recv().decode() + "\n> ", end="", flush=True)
    except (CryptoError, OSError):
        print("\n[connection closed]")


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    username = input("Username: ")
    password = getpass("Password: ")
    priv = key_management.load_private_key(f"data/{username}_priv.bin", password)
    server_pub = key_management.load_public_key("data/server_pub.pem")
    sock = socket.create_connection((host, 5000))
    ch = client_handshake(sock, username, password, priv, server_pub)
    print("Secure channel established. /quit to exit.")
    threading.Thread(target=receiver, args=(ch,), daemon=True).start()
    while True:
        text = input("> ")
        if text == "/quit":
            break
        ch.send(text.encode())
    ch.close()


if __name__ == "__main__":
    main()
