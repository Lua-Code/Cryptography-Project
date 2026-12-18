import queue

from suite import block_cipher
from suite.worker import EncryptionWorker


def test_worker_encrypts_queue():
    plain, cipher = queue.Queue(), queue.Queue()
    worker = EncryptionWorker(plain, cipher)
    worker.start()
    for msg in (b"one", b"two", None):  # None stops the worker
        plain.put(msg)
    worker.join(5)
    assert not worker.is_alive()
    for msg in (b"one", b"two"):
        assert block_cipher.decrypt(worker.key, cipher.get(timeout=1)) == msg
