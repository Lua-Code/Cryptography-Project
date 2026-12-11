from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes

from suite import block_cipher, public_key
from suite.errors import DecryptionError, KeyStoreError

SALT_SIZE = 16


def generate_session_key() -> bytes:
    """Generate a random session key for symmetric encryption."""
    return block_cipher.generate_key(32)


def wrap_key(public_pem: bytes, key: bytes) -> bytes:
    """Wrap (encrypt) the session key using the provided RSA public key."""
    return public_key.rsa_encrypt(public_pem, key)


def unwrap_key(private_pem: bytes, ciphertext: bytes) -> bytes:
    """Unwrap (decrypt) the session key using the provided RSA private key."""
    return public_key.rsa_decrypt(private_pem, ciphertext)


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a symmetric key from the password using scrypt."""
    return scrypt(password, salt, key_len=32, N=2**15, r=8, p=1)


def save_private_key(path: str, private_pem: bytes, password: str) -> None:
    """Save the private key to a file, encrypting it with the provided password."""
    salt = get_random_bytes(SALT_SIZE)
    ciphertext = block_cipher.encrypt(derive_key(password, salt), private_pem)
    try:
        with open(path, "wb") as f:
            f.write(salt + ciphertext)
    except OSError as e:
        raise KeyStoreError(f"Failed to write private key to {path}: {e}") from e


def load_private_key(path: str, password: str) -> bytes:
    """Load the private key from a file, decrypting it with the provided password."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        raise KeyStoreError(f"Failed to read private key from {path}: {e}") from e
    if len(data) < SALT_SIZE:
        raise KeyStoreError("Key File Corrupted")
    salt, ciphertext = data[:SALT_SIZE], data[SALT_SIZE:]
    try:
        return block_cipher.decrypt(derive_key(password, salt), ciphertext)
    except DecryptionError as e:
        raise KeyStoreError(
            "Failed to decrypt private key. Possibly wrong password."
        ) from e


def save_public_key(path: str, public_pem: bytes) -> None:
    """Save the public key to a file."""
    try:
        with open(path, "wb") as f:
            f.write(public_pem)
    except OSError as e:
        raise KeyStoreError(f"Failed to write public key to {path}: {e}") from e


def load_public_key(path: str) -> bytes:
    """Load the public key from a file."""
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as e:
        raise KeyStoreError(f"Failed to read public key from {path}: {e}") from e
