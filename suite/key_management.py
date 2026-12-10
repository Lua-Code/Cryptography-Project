def generate_session_key() -> bytes:
    """Generate a random session key for symmetric encryption."""
    
def wrap_key(public_pem: bytes, key: bytes) -> bytes:
    """Wrap (encrypt) the session key using the provided RSA public key."""
    
def unwrap_key(private_pem: bytes, blob: bytes) -> bytes:
    """Unwrap (decrypt) the session key using the provided RSA private key."""

def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a symmetric key from the password using PBKDF2."""

def save_private_key(path: str, private_pem: bytes, password: str) -> None:
    """Save the private key to a file, encrypting it with the provided password."""
    
def load_private_key(path: str, password: str) -> bytes:
    """Load the private key from a file, decrypting it with the provided password."""
    
def save_public_key(path: str, public_pem: bytes) -> None:
    """Save the public key to a file."""
    
def load_public_key(path: str) -> bytes:
    """Load the public key from a file."""