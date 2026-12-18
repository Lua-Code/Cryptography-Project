from suite import hashing

ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_sha256_known_value():
    assert hashing.sha256_hex(b"abc") == ABC
    assert hashing.sha256(b"abc").hex() == ABC


def test_hmac():
    t = hashing.hmac_sha256(b"key", b"data")
    assert hashing.verify_hmac(b"key", b"data", t)
    assert not hashing.verify_hmac(b"key", b"datb", t)


def test_file_hash(tmp_path):
    f = tmp_path / "big.bin"
    data = b"x" * 200_000  # larger than one read chunk
    f.write_bytes(data)
    assert hashing.file_sha256(str(f)) == hashing.sha256_hex(data)


def test_verify_integrity():
    assert hashing.verify_integrity(b"abc", ABC.upper())
    assert not hashing.verify_integrity(b"abd", ABC)
