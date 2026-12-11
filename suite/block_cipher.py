from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from suite.errors import DecryptionError

NONCE_SIZE = 12
TAG_SIZE = 16


def generate_key(key_size: int = 32) -> bytes:
    """Generate a random key of the specified size in bytes"""
    if key_size not in (16, 24, 32):
        raise ValueError("Key size must be 16, 24, or 32 bytes.")
    return get_random_bytes(key_size)


def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt the plaintext using the provided key and return the ciphertext"""
    nonce = get_random_bytes(NONCE_SIZE)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return nonce + ct + tag


def decrypt(key: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    """Decrypt the ciphertext using the provided key and return the plaintext"""
    if len(ciphertext) < NONCE_SIZE + TAG_SIZE:
        raise DecryptionError("Ciphertext is too short.")
    nonce, ct, tag = (
        ciphertext[:NONCE_SIZE],
        ciphertext[NONCE_SIZE:-TAG_SIZE],
        ciphertext[-TAG_SIZE:],
    )
    try:
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        return cipher.decrypt_and_verify(ct, tag)
    except (ValueError, KeyError) as e:
        raise DecryptionError("authentication failed.") from e
