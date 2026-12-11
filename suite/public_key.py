from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

from suite.errors import DecryptionError


def generate_keypair(bits: int = 2048) -> tuple[bytes, bytes]:
    """Generate a public/private key pair for asymmetric encryption."""
    key = RSA.generate(bits)
    return key.export_key(), key.publickey().export_key()


def rsa_encrypt(public_pem: bytes, data: bytes) -> bytes:
    """Encrypt the plaintext using the provided RSA public key."""
    return PKCS1_OAEP.new(RSA.import_key(public_pem), hashAlgo=SHA256).encrypt(data)


def rsa_decrypt(private_pem: bytes, ciphertext: bytes) -> bytes:
    """Decrypt the ciphertext using the provided RSA private key."""
    try:
        return PKCS1_OAEP.new(RSA.import_key(private_pem), hashAlgo=SHA256).decrypt(
            ciphertext
        )
    except (ValueError, KeyError) as e:
        raise DecryptionError("Decryption failed.") from e


def sign(private_pem: bytes, data: bytes) -> bytes:
    """Sign the data using the provided RSA private key."""
    return pss.new(RSA.import_key(private_pem)).sign(SHA256.new(data))


def verify(public_pem: bytes, data: bytes, signature: bytes) -> bool:
    """Verify the signature of the data using the provided RSA public key."""
    try:
        pss.new(RSA.import_key(public_pem)).verify(SHA256.new(data), signature)
        return True
    except (ValueError, TypeError):
        return False
