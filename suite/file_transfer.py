import hashlib
import hmac
import json
import os
import tempfile

from suite import hashing
from suite.errors import ProtocolError

CHUNK = 64*1024
MAX_SIZE = 50*1024*1024
T, F, D, E = b"T", b"F", b"D", b"E"

def send_text(ch,text: str) -> None:
    """Send a text message over the channel"""
    ch.send(T + text.encode())
    
def send_file(ch, path: str) -> None:
    """Send a file over the channel"""
    header = {
        "name": os.path.basename(path),
        "size": os.path.getsize(path),
        "sha256": hashing.file_sha256(path),
    }
    ch.send(F + json.dumps(header).encode())
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            ch.send(D + chunk)
    ch.send(E)
    
class FileReceiver:
    """State machine fed by begin() / chunk() / finish(). One transfer at a time"""
    def __init__(self,dest_dir: str):
        self.dest_dir = dest_dir
        self._reset()
    
    def _reset(self):
        self.header = self.fh = self.tmp = self.hash = None
        self.received = 0
        
    def begin(self, payload: bytes) -> None:
        """Start a new transfer"""
        self.abort()
        try:
            h = json.loads(payload)
            name = os.path.basename(str(h["name"]))
            size, digest = int(h["size"]), str(h["sha256"]).lower()
        except (ValueError, KeyError, TypeError) as e:
            raise ProtocolError("Invalid file header") from e
        if name in ("", ".", "..") or not 0 <= size <= MAX_SIZE:
            raise ProtocolError("rejected file header")
        
        os.makedirs(self.dest_dir, exist_ok=True)
        fd, self.tmp = tempfile.mkstemp(dir=self.dest_dir, suffix=".part")
        self.fh = os.fdopen(fd, "wb")
        self.header = {"name": name, "size": size, "sha256": digest}
        self.hash = hashlib.sha256()
        
    def chunk(self, data: bytes) -> None:
        """Add a chunk to the current transfer"""
        if self.fh is None:
            raise ProtocolError("No transfer in progress")
        self.received += len(data)
        if self.received > self.header["size"]:
            self.abort()
            raise ProtocolError("Received too much data")
        self.fh.write(data)
        self.hash.update(data)
        
    def finish(self) -> tuple[bool,str]:
        """Returns (hash_ok, filename). Bad files are deleted"""
        if self.fh is None:
            raise ProtocolError("end withoiyut header")
        self.fh.close()
        h, temp = self.header, self.tmp
        ok = (self.received == h["size"] and hmac.compare_digest(self.hash.hexdigest(), h["sha256"]))
        if ok:
            os.replace(temp,os.path.join(self.dest_dir,h["name"]))
        else:
            os.remove(temp)
        self._reset()
        return ok, h["name"]
    
    def abort(self) -> None:
        """Call on disconnect: deletes any partial file"""
        if self.fh:
            self.fh.close()
            os.remove(self.tmp)
        self._reset()
        
        