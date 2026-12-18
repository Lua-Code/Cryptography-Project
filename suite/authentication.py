import hmac
import os
import re
import sqlite3
import threading

from Crypto.Random import get_random_bytes

from suite import key_management, public_key
from suite.errors import AuthError
from suite.key_management import SALT_SIZE, derive_key


def check_username(name: str) -> None:
    """Names become file names, so allow only safe characters"""
    if not re.fullmatch(r"[A-Za-z0-9_]{1,32}", name):
        raise ValueError("Use 1-32 letters, digits or underscores for the name")
    if name.lower() == "server":
        raise ValueError("The name 'server' is reserved")


class UserStore:
    def __init__(self, db_path: str):
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock:
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS users ("
                "username TEXT PRIMARY KEY, pw_hash BLOB NOT NULL, "
                "salt BLOB NOT NULL, public_pem BLOB NOT NULL)"
            )
            self.db.commit()

    def register(self, username: str, password: str, public_pem: bytes) -> None:
        """Register a new user with the given username and password"""
        check_username(username)
        if not password:
            raise ValueError("Password cannot be empty")
        salt = get_random_bytes(SALT_SIZE)
        try:
            with self._lock:
                self.db.execute(
                                "INSERT INTO users VALUES (?, ?, ?, ?)",
                                (username, derive_key(password, salt), salt, public_pem),
                            )
                self.db.commit()
        except sqlite3.IntegrityError:
            raise AuthError("Username already exists")

    def verify_password(self, username: str, password: str) -> bool:
        """Verify the password for the given username"""
        with self._lock:
            row = self.db.execute(
                        "SELECT pw_hash, salt FROM users WHERE username = ?", (username,)
                    ).fetchone()
        if row is None:
            derive_key(
                password, b"\x00" * 16
            )  # dummy work: avoids timing leak on unknown users
            return False
        pw_hash, salt = row
        return hmac.compare_digest(derive_key(password, salt), pw_hash)

    def get_public_key(self, username: str) -> bytes:
        """Retrieve the public key for the given username"""
        row = self.db.execute(
            "SELECT public_pem FROM users WHERE username = ?", (username,)
        ).fetchone()
        if row is None:
            raise AuthError("unknown user")
        return row[0]


def register_user(store: UserStore, data_dir: str, username: str, password: str) -> str:
    """Create a user and their key files. Returns the private key path"""
    check_username(username)
    priv_path = os.path.join(data_dir, f"{username}_priv.bin")
    if os.path.exists(priv_path):
        raise AuthError(f"A key already exists for {username}")
    priv, pub = public_key.generate_keypair()
    store.register(username, password, pub)
    key_management.save_private_key(priv_path, priv, password)
    key_management.save_public_key(os.path.join(data_dir, f"{username}_pub.pem"), pub)
    return priv_path


def create_challenge() -> bytes:
    """Create a random challenge for authentication"""
    return get_random_bytes(32)


def sign_challenge(private_pem: bytes, challenge: bytes) -> bytes:
    """Sign the challenge using the provided RSA private key"""
    return public_key.sign(private_pem, challenge)


def verify_challenge(
    store: UserStore, username: str, challenge: bytes, signature: bytes
) -> bool:
    """Verify the signed challenge using the user's public key"""
    try:
        pub = store.get_public_key(username)
    except AuthError:
        return False
    return public_key.verify(pub, challenge, signature)
