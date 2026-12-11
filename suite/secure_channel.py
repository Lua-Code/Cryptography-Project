import struct
import threading

from suite import authentication, block_cipher, key_management
from suite.authentication import UserStore
from suite.errors import AuthError, DecryptionError, ProtocolError

MAX_FRAME = 1024 * 1024 + 64


def _recv_exact(sock, n: int) -> bytes:
    """Receive exactly n bytes from the socket"""
    data = b""
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            raise ProtocolError("Connection closed unexpectedly")
        data += packet
    return data


def send_frame(sock, data: bytes) -> None:
    """Send a length-prefixed frame over the socket"""
    length = struct.pack(">I", len(data))
    sock.sendall(length + data)


def recv_frame(sock) -> bytes:
    """Receive a length-prefixed frame from the socket"""
    (n,) = struct.unpack(">I", _recv_exact(sock, 4))
    if n > MAX_FRAME:
        raise ProtocolError("frame too large")
    return _recv_exact(sock, n)


class SecureChannel:
    def __init__(self, sock, session_key: bytes, role: str):
        """Initialize the secure channel with a socket and a session key"""
        if role not in (b"C", b"S"):
            raise ValueError("Role must be 'C' (client) or 'S' (server)")
        self.sock, self.session_key, self.role = sock, session_key, role
        self.peer = b"S" if role == b"C" else b"C"
        self.send_ctr = 0
        self.recv_ctr = 0
        self._send_lock = threading.Lock()

    def send(self, message: bytes) -> None:
        """Send message over the secure channel, encrypting it with the session key"""
        with self._send_lock:
            aad = self.role + struct.pack(">Q", self.send_ctr)
            send_frame(self.sock, block_cipher.encrypt(self.session_key, message, aad))
            self.send_ctr += 1

    def recv(self) -> bytes:
        """Receive message from the secure channel, decrypting it with the session key"""
        ciphertext = recv_frame(self.sock)
        aad = self.peer + struct.pack(">Q", self.recv_ctr)
        msg = block_cipher.decrypt(self.session_key, ciphertext, aad)
        self.recv_ctr += 1
        return msg

    def close(self) -> None:
        """Close the secure channel"""
        self.sock.close()


def client_handshake(
    sock,
    username: str,
    password: str,
    client_private_pem: bytes,
    server_public_pem: bytes,
) -> SecureChannel:
    """Perform the client-side handshake to establish a secure channel."""
    send_frame(sock, username.encode())
    challenge = recv_frame(sock)
    session_key = key_management.generate_session_key()
    wrapped_key = key_management.wrap_key(server_public_pem, session_key)
    sig = authentication.sign_challenge(client_private_pem, challenge + wrapped_key)

    send_frame(sock, wrapped_key)
    send_frame(sock, sig)

    channel = SecureChannel(sock, session_key, b"C")
    if channel.recv() != b"READY":
        raise AuthError("Handshake failed")
    channel.send(password.encode())
    if channel.recv() != b"OK":
        raise AuthError("Authentication failed")
    return channel


def server_handshake(
    sock, server_private_pem: bytes, store: UserStore
) -> tuple[SecureChannel, str]:
    """Perform the server-side handshake to establish a secure channel."""
    try:
        username = recv_frame(sock).decode()
    except UnicodeDecodeError as e:
        raise ProtocolError("Invalid username") from e
    challenge = authentication.create_challenge()
    send_frame(sock, challenge)
    wrapped_key = recv_frame(sock)
    sig = recv_frame(sock)

    if not authentication.verify_challenge(
        store, username, challenge + wrapped_key, sig
    ):
        raise AuthError("Invalid signature or unknown user")

    try:
        session_key = key_management.unwrap_key(server_private_pem, wrapped_key)
    except DecryptionError as e:
        raise AuthError("Failed to unwrap session key") from e

    if len(session_key) != 32:
        raise ProtocolError("Invalid session key length")

    channel = SecureChannel(sock, session_key, b"S")
    channel.send(b"READY")
    try:
        password = channel.recv().decode()
    except UnicodeDecodeError as e:
        raise ProtocolError("Invalid password") from e
    if not store.verify_password(username, password):
        channel.send(b"FAIL")
        raise AuthError("Authentication failed")
    channel.send(b"OK")
    return channel, username
