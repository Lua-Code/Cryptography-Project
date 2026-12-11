import pytest

from suite import authentication as auth
from suite import key_management, public_key
from suite.errors import AuthError, KeyStoreError


def test_key_wrap_roundtrip():
    priv, pub = public_key.generate_keypair()
    k = key_management.generate_session_key()
    assert k == key_management.unwrap_key(priv, key_management.wrap_key(pub, k))


def test_private_key_storage(tmp_path):
    priv, _ = public_key.generate_keypair()
    p = str(tmp_path / "priv.bin")
    key_management.save_private_key(p, priv, "pw123")
    assert key_management.load_private_key(p, "pw123") == priv
    with pytest.raises(KeyStoreError):
        key_management.load_private_key(p, "wrong")
    with open(p, "rb") as f:
        assert priv not in f.read()



def test_register_login(tmp_path):
    _, pub = public_key.generate_keypair()
    s = auth.UserStore(str(tmp_path / "u.db"))
    s.register("kevin", "secret", pub)
    assert s.verify_password("kevin", "secret")
    assert not s.verify_password("kevin", "nope")
    assert not s.verify_password("ghost", "secret")
    with pytest.raises(AuthError):
        s.register("kevin", "other", pub)


def test_challenge_response(tmp_path):
    priv, pub = public_key.generate_keypair()
    s = auth.UserStore(str(tmp_path / "u.db"))
    s.register("kevin", "secret", pub)
    c = auth.create_challenge()
    sig = auth.sign_challenge(priv, c)
    assert auth.verify_challenge(s, "kevin", c, sig)
    assert not auth.verify_challenge(
        s, "kevin", auth.create_challenge(), sig
    )  # replayed sig
    assert not auth.verify_challenge(s, "ghost", c, sig)
