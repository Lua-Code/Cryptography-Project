import os
import socket
import sys
import threading
from getpass import getpass

from suite import key_management
from suite.errors import CryptoError
from suite.file_transfer import MAX_SIZE, send_file, send_text
from suite.secure_channel import client_handshake


def receiver(ch):
    try:
        while True:
            print("\r" + ch.recv()[1:].decode() + "\n> ", end="", flush=True)
    except (CryptoError, OSError, UnicodeDecodeError):
        print("\n[connection closed]")


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    username = input("Username: ")
    password = getpass("Password: ")
    try:
        priv = key_management.load_private_key(f"data/{username}_priv.bin", password)
        server_pub = key_management.load_public_key("data/server_pub.pem")
        sock = socket.create_connection((host, 5000))
        ch = client_handshake(sock, username, password, priv, server_pub)
    except (CryptoError, OSError, ValueError) as e:
        print(f"Could not connect: {e}")
        return
    print("Secure channel established. /send <path> to upload, /quit to exit.")
    threading.Thread(target=receiver, args=(ch,), daemon=True).start()
    try:
        while True:
            text = input("> ")
            if text == "/quit":
                break
            if text.startswith("/send "):
                path = text[6:].strip().strip('"')
                if not os.path.isfile(path):
                    print("file not found")
                elif os.path.getsize(path) > MAX_SIZE:
                    print("file too large (50 MB limit)")
                else:
                    send_file(ch, path)
                continue
            send_text(ch, text)
    except (CryptoError, OSError) as e:
        print(f"[connection lost: {e}]")
    finally:
        ch.close()


if __name__ == "__main__":
    main()