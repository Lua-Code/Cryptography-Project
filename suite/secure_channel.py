from suite.authentication import UserStore


class SecureChannel:
    def __init__(self, sock, session_key: bytes):
        """Initialize the secure channel with a socket and a session key."""

    def send(self, message: bytes) -> None:
        """Send message over the secure channel, encrypting it with the session key."""

    def recv(self) -> bytes:
        """Receive message from the secure channel, decrypting it with the session key."""

    def close(self) -> None:
        """Close the secure channel."""


def client_handshake(
    sock,
    username: str,
    password: str,
    client_private_pem: bytes,
    server_public_pem: bytes,
) -> SecureChannel:
    """Perform the client-side handshake to establish a secure channel."""


def server_handshake(
    sock, server_private_pem: bytes, store: UserStore
) -> tuple[SecureChannel, str]:
    """Perform the server-side handshake to establish a secure channel."""
