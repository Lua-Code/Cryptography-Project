import base64
import hmac
import os
import sys
from getpass import getpass

from suite import block_cipher, hashing, public_key
from suite import key_management as km
from suite.authentication import UserStore, check_username, register_user
from suite.errors import CryptoError

DATA = "data"
b64 = lambda b: base64.b64encode(b).decode()
unb64 = lambda s: base64.b64decode(s.strip())
priv_path = lambda n: f"{DATA}/{n}_priv.bin"
pub_path = lambda n: f"{DATA}/{n}_pub.pem"

def gen_keys():
    name = input("Key name: ")
    check_username(name)
    if os.path.exists(priv_path(name)):
        print(f"A key named {name} already exists")
        return
    pw = getpass("Password to protect the private key: ")
    priv, pub = public_key.generate_keypair()
    km.save_private_key(priv_path(name), priv, pw)
    km.save_public_key(pub_path(name), pub)
    print(f"Saved {priv_path(name)} (encrypted) and {pub_path(name)}")

def aes_encrypt():
    key = block_cipher.generate_key()
    blob = block_cipher.encrypt(key, input("Message: ").encode())
    print("Key (keep secret):", b64(key))
    print("Ciphertext:", b64(blob))

def aes_decrypt():
    key = unb64(input("Key (base64): "))
    blob = unb64(input("Ciphertext (base64): "))
    print("Plaintext:", block_cipher.decrypt(key, blob).decode())

def wrap():
    pub = km.load_public_key(pub_path(input("Partner's key name: ")))
    key = km.generate_session_key()
    print("Session key (keep secret):", b64(key))
    print("Wrapped for partner:", b64(km.wrap_key(pub, key)))

def unwrap():
    name = input("Your key name: ")
    priv = km.load_private_key(priv_path(name), getpass("Password: "))
    print("Session key:", b64(km.unwrap_key(priv, unb64(input("Wrapped key (base64): ")))))

def sign_msg():
    priv = km.load_private_key(priv_path(input("Your key name: ")), getpass("Password: "))
    print("Signature:", b64(public_key.sign(priv, input("Message: ").encode())))

def verify_msg():
    pub = km.load_public_key(pub_path(input("Signer's key name: ")))
    ok = public_key.verify(pub, input("Message: ").encode(), unb64(input("Signature (base64): ")))
    print("VALID signature" if ok else "INVALID signature")

def hash_text():
    print("SHA-256:", hashing.sha256_hex(input("Text: ").encode()))

def hash_file():
    digest = hashing.file_sha256(input("File path: "))
    print("SHA-256:", digest)
    expected = input("Expected hash to verify (Enter to skip): ").strip().lower()
    if expected:
        print("Integrity OK" if hmac.compare_digest(digest, expected) else "Integrity FAILED")

def register():
    name, pw = input("Username: "), getpass("Password: ")
    register_user(UserStore(f"{DATA}/users.db"), DATA, name, pw)
    print("Registered. Private key saved, encrypted with your password.")

def login():
    ok = UserStore(f"{DATA}/users.db").verify_password(input("Username: "), getpass("Password: "))
    print("Login OK" if ok else "Login FAILED")

def run_server():
    from services import server
    try:
        server.main()
    except KeyboardInterrupt:
        print("\nServer stopped")

def run_client():
    from services import client
    sys.argv = ["client", input("Server host [127.0.0.1]: ").strip() or "127.0.0.1"]
    client.main()

MENU = {
    "1": ("Generate RSA keypair (password-protected)", gen_keys),
    "2": ("AES-256-GCM encrypt a message", aes_encrypt),
    "3": ("AES-256-GCM decrypt a message", aes_decrypt),
    "4": ("Create session key wrapped for a partner (RSA)", wrap),
    "5": ("Unwrap a session key sent to me", unwrap),
    "6": ("Sign a message", sign_msg),
    "7": ("Verify a signature", verify_msg),
    "8": ("Hash text (SHA-256)", hash_text),
    "9": ("Hash / verify a file (SHA-256)", hash_file),
    "10": ("Register user", register),
    "11": ("Login check", login),
    "12": ("Start secure chat server", run_server),
    "13": ("Connect secure chat client", run_client),
    "0": ("Exit", None),
}

def main():
    os.makedirs(DATA, exist_ok=True)
    while True:
        print("\n=== Secure Communication Suite ===")
        for k, (label, _) in MENU.items():
            print(f"{k:>2}. {label}")
        choice = input("> ").strip()
        if choice == "0":
            break
        if choice not in MENU:
            print("Invalid choice")
            continue
        try:
            MENU[choice][1]()
        except (CryptoError, OSError, ValueError) as e:
            print("Error:", e)

if __name__ == "__main__":
    main()