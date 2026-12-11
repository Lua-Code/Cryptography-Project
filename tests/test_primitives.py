import pytest

from suite import block_cipher, hashing, public_key
from suite.errors import DecryptionError


def test_aes_roundtrip():
    key = block_cipher.generate_key()
    plaintext = b"Hello, World!"
    aad = b"Additional Data"
    ciphertext = block_cipher.encrypt(key, plaintext, aad)
    decrypted = block_cipher.decrypt(key, ciphertext, aad)
    assert decrypted == plaintext


def test_aes_tampering():
    key = block_cipher.generate_key()
    plaintext = b"Hello, World!"
    aad = b"Additional Data"
    ciphertext = block_cipher.encrypt(key, plaintext, aad)
    tampered_ciphertext = bytearray(ciphertext)
    tampered_ciphertext[-1] ^= 0x01  # Flip the last bit
    with pytest.raises(DecryptionError):
        block_cipher.decrypt(key, bytes(tampered_ciphertext), aad)


def test_aes_wrong_key_and_aad():
    key = block_cipher.generate_key()
    plaintext = b"Hello, World!"
    aad = b"Additional Data"
    ciphertext = block_cipher.encrypt(key, plaintext, aad)
    with pytest.raises(DecryptionError):
        block_cipher.decrypt(block_cipher.generate_key(), ciphertext, b"a")
    with pytest.raises(DecryptionError):
        block_cipher.decrypt(key, ciphertext, b"a")


def test_rsa_encrypt_and_sign():
    priv, pub = public_key.generate_keypair()
    assert (
        public_key.rsa_decrypt(priv, public_key.rsa_encrypt(pub, b"k" * 32))
        == b"k" * 32
    )
    sig = public_key.sign(priv, b"message")
    assert public_key.verify(pub, b"message", sig)
    assert not public_key.verify(pub, b"other", sig)


def test_hashing():
    assert hashing.sha256_hex(b"abc").startswith("ba7816bf")
    t = hashing.hmac_sha256(b"key", b"data")
    assert hashing.verify_hmac(b"key", b"data", t)
    assert not hashing.verify_hmac(b"key", b"datb", t)
