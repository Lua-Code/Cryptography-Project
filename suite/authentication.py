class UserStore:
    def __init__(self,db_path: str):
        """Initialize the user store with a path to the database."""
        
    def register(self,username: str, password: str,public_pem: bytes) -> None:
        """Register a new user with the given username and password."""
        
    def verify_password(self,username: str, password: str) -> bool:
        """Verify the password for the given username."""
        
    def get_public_key(self,username: str) -> bytes:
        """Retrieve the public key for the given username."""
        
def create_challenge() -> bytes:
    """Create a random challenge for authentication."""
    
def sign_challenge(private_pem: bytes, challenge: bytes) -> bytes:
    """Sign the challenge using the provided RSA private key."""
    
def verify_challenge(store: UserStore, username: str,challenge: bytes, signature: bytes) -> bool:
    """Verify the signed challenge using the user's public key."""
    
        