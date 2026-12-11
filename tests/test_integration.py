import socket
import threading

import pytest

from suite import key_management as km
from suite import public_key as pk
from suite.authentication import UserStore
from suite.errors import AuthError, DecryptionError
from suite.secure_channel import (
    SecureChannel,
    client_handshake,
    recv_frame,
    send_frame,
    server_handshake,
)


def _pair():
    a, b = socket.socketpair()
    a.settimeout(5)
    b.settimeout(5)
    return a, b

def _setup(tmp_path):
    srv_priv, srv_pub = pk.generate_keypair()
    cli_priv, cli_pub = pk.generate_keypair()
    store = UserStore(str(tmp_path / "u.db"))
    store.register("kevin", "secret", cli_pub)
    return srv_priv, srv_pub, cli_priv, store

def run_server(fn, *args):
    res = {}
    def target():
        try:
            res["value"] = fn(*args)
        except BaseException as e:
            res["error"] = e
    t = threading.Thread(target=target)
    t.start()
    return t, res

def test_handshake_and_messaging(tmp_path):
    srv_priv, srv_pub, cli_priv, store = _setup(tmp_path)
    a, b = _pair()
    t, res = run_server(server_handshake, b, srv_priv, store)
    try:
        ch = client_handshake(a, "kevin", "secret", cli_priv, srv_pub)
    except Exception:
        t.join(10)
        if "error" in res:
            raise res["error"]     # shows the server's real error
        raise
    t.join(10)
    srv_ch, user = res["value"]
    assert user == "kevin"
    ch.send(b"hi")
    assert srv_ch.recv() == b"hi"
    srv_ch.send(b"yo")
    assert ch.recv() == b"yo"

def test_wrong_password(tmp_path):
    srv_priv, srv_pub, cli_priv, store = _setup(tmp_path)
    a, b = _pair()
    errors = []
    def server():
        try:
            server_handshake(b, srv_priv, store)
        except AuthError as e:
            errors.append(e)
    t = threading.Thread(target=server)
    t.start()
    with pytest.raises(AuthError):
        client_handshake(a, "kevin", "WRONG", cli_priv, srv_pub)
    t.join()
    assert errors

def test_replay_rejected():
    a, b = _pair()
    key = km.generate_session_key()
    c, s = SecureChannel(a, key, b"C"), SecureChannel(b, key, b"S")
    c.send(b"pay 100")
    raw = recv_frame(b)                      # attacker captures the frame
    send_frame(a, raw)
    send_frame(a, raw)                       # ...and replays it
    assert s.recv() == b"pay 100"
    with pytest.raises(DecryptionError):
        s.recv()

def test_tampered_frame_rejected():
    a, b = _pair()
    key = km.generate_session_key()
    c, s = SecureChannel(a, key, b"C"), SecureChannel(b, key, b"S")
    c.send(b"hello")
    raw = bytearray(recv_frame(b))
    raw[14] ^= 1
    send_frame(a, bytes(raw))
    with pytest.raises(DecryptionError):
        s.recv()