import hashlib
import hmac


def sha256(data: bytes) -> bytes:
    """Compute the SHA-256 hash of the input data."""
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Compute the SHA-256 hash of the input data and return it as a hexadecimal string."""
    return hashlib.sha256(data).hexdigest()


def file_sha256(file_path: str) -> str:
    """Compute the SHA-256 hash of the contents of the specified file."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Compute the HMAC-SHA256 of the input data using the provided key."""
    return hmac.new(key, data, hashlib.sha256).digest()


def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool:
    """Verify that the HMAC-SHA256 of the input data matches the expected HMAC."""
    return hmac.compare_digest(hmac_sha256(key, data), tag)


def verify_integrity(data: bytes, expected_hex: str) -> bool:
    """Verify the integrity of the data against an expected SHA-256 hash."""
    return hmac.compare_digest(sha256_hex(data), expected_hex.lower())
