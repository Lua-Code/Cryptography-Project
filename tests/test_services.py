import socket
import threading

import pytest

from services import client, server
from suite import key_management as km
from suite import public_key as pk
from suite.authentication import UserStore, register_user
from suite.errors import AuthError, ProtocolError
from suite.file_transfer import send_text
from suite.secure_channel import client_handshake


@pytest.fixture
def store(tmp_path):
    return UserStore(str(tmp_path / "users.db"))


@pytest.fixture
def connect(tmp_path, store, monkeypatch):
    """Returns a function that logs a registered user in to the real server handler"""
    monkeypatch.setattr(server, "DATA", str(tmp_path))
    srv_priv, srv_pub = pk.generate_keypair()
    channels, threads = [], []

    def _connect(user):
        a, b = socket.socketpair()
        a.settimeout(5)
        t = threading.Thread(target=server.handle, args=(b, user, srv_priv, store))
        t.start()
        threads.append(t)
        priv = km.load_private_key(str(tmp_path / f"{user}_priv.bin"), "pw")
        ch = client_handshake(a, user, "pw", priv, srv_pub)
        channels.append(ch)
        return ch

    yield _connect
    for ch in channels:
        ch.close()
    for t in threads:
        t.join(5)
    assert server.clients == {}


def test_registered_users_can_chat(tmp_path, store, connect):
    for name in ("alice", "bob"):
        register_user(store, str(tmp_path), name, "pw")
    alice = connect("alice")
    assert alice.recv() == b"Tserver: alice joined"
    bob = connect("bob")
    assert alice.recv() == b"Tserver: bob joined"
    send_text(bob, "hi")
    assert alice.recv() == b"Tbob: hi"


def test_second_login_rejected(tmp_path, store, connect):
    for name in ("alice", "bob"):
        register_user(store, str(tmp_path), name, "pw")
    first = connect("alice")
    assert first.recv() == b"Tserver: alice joined"
    second = connect("alice")
    assert b"already logged in" in second.recv()
    with pytest.raises((ProtocolError, OSError)):
        second.recv()
    connect("bob")  # the first session still receives messages
    assert first.recv() == b"Tserver: bob joined"


@pytest.mark.parametrize(
    "name", ["", "..\\x", "../x", "a b", "a\n", "é", "a" * 33, "server", "SERVER"]
)
def test_bad_usernames_rejected(tmp_path, store, name):
    with pytest.raises(ValueError):
        register_user(store, str(tmp_path), name, "pw")
    with pytest.raises(ValueError):
        store.register(name, "pw", b"pem")


def test_existing_key_not_overwritten(tmp_path, store):
    key = tmp_path / "alice_priv.bin"
    key.write_bytes(b"existing key")
    with pytest.raises(AuthError):
        register_user(store, str(tmp_path), "alice", "pw")
    assert key.read_bytes() == b"existing key"
    assert not store.verify_password("alice", "pw")


def test_client_wrong_password_has_no_traceback(tmp_path, store, monkeypatch, capsys):
    (tmp_path / "data").mkdir()
    register_user(store, str(tmp_path / "data"), "alice", "pw")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("builtins.input", lambda _: "alice")
    monkeypatch.setattr(client, "getpass", lambda _: "wrong")
    client.main()
    assert "Could not connect" in capsys.readouterr().out
