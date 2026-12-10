def generate_keypair(bits: int = 2048) -> tuple[bytes, bytes]:
    """Generate a public/private key pair for asymmetric encryption."""
    
def rsa_encrypt(public_pem: bytes, data: bytes) -> bytes:
    """Encrypt the plaintext using the provided RSA public key."""
    
def rsa_decrypt(private_pem: bytes, blob: bytes) -> bytes:
    """Decrypt the ciphertext using the provided RSA private key."""
    
def sign(private_pem: bytes, data: bytes) -> bytes:
    """Sign the data using the provided RSA private key."""
    
def verify(public_pem: bytes, data: bytes, signature: bytes) -> bool:
    """Verify the signature of the data using the provided RSA public key."""
    