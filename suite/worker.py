# suite/worker.py
import threading

from suite import block_cipher


class EncryptionWorker(threading.Thread):
    def __init__(self, plaintext_queue, ciphertext_queue, key=None):
        super().__init__(daemon=True)
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.key = key or block_cipher.generate_key()

    def run(self):
        while True:
            plaintext = self.plaintext_queue.get()
            if plaintext is None:
                break
            self.ciphertext_queue.put(block_cipher.encrypt(self.key, plaintext))