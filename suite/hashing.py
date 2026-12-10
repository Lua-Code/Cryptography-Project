def sha256(data: bytes) -> bytes:
    """Compute the SHA-256 hash of the input data."""
    
def sha256_hex(data: bytes) -> str:
    """Compute the SHA-256 hash of the input data and return it as a hexadecimal string."""
    
def file_sha256(file_path: str) -> str:
    """Compute the SHA-256 hash of the contents of the specified file."""
    
def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Compute the HMAC-SHA256 of the input data using the provided key."""
    
def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool:
    """Verify that the HMAC-SHA256 of the input data matches the expected HMAC."""
    
def verify_integrity(data: bytes, expected_hex: str) -> bool:
    """Verify the integrity of the data using HMAC-SHA256."""
    