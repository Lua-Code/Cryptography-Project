# tests/test_file_transfer.py
import hashlib
import json
import os

from suite.file_transfer import D, E, F, FileReceiver, send_file


class Pipe:
    def __init__(self): self.msgs = []
    def send(self, m): self.msgs.append(bytes(m))

def feed(rx, msgs):
    result = None
    for m in msgs:
        kind, body = m[:1], m[1:]
        if kind == F: rx.begin(body)
        elif kind == D: rx.chunk(body)
        elif kind == E: result = rx.finish()
    return result

def _make_file(tmp_path, size=200_000):
    src = tmp_path / "doc.bin"
    src.write_bytes(os.urandom(size))
    return src

def test_transfer_ok(tmp_path):
    src, p = _make_file(tmp_path), Pipe()
    send_file(p, str(src))
    ok, _ = feed(FileReceiver(str(tmp_path / "in")), p.msgs)
    assert ok and (tmp_path / "in" / "doc.bin").read_bytes() == src.read_bytes()

def test_tampered_chunk_rejected(tmp_path):
    src, p = _make_file(tmp_path), Pipe()
    send_file(p, str(src))
    bad = bytearray(p.msgs[1]); bad[10] ^= 1
    p.msgs[1] = bytes(bad)
    ok, _ = feed(FileReceiver(str(tmp_path / "in")), p.msgs)
    assert not ok
    assert os.listdir(tmp_path / "in") == []          # nothing left behind

def test_path_traversal_blocked(tmp_path):
    rx = FileReceiver(str(tmp_path / "in"))
    rx.begin(json.dumps({"name": "../evil.txt", "size": 3,
                         "sha256": hashlib.sha256(b"abc").hexdigest()}).encode())
    rx.chunk(b"abc")
    assert rx.finish()[0]
    assert (tmp_path / "in" / "evil.txt").exists()
    assert not (tmp_path / "evil.txt").exists()