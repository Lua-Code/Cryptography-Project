import csv
import os
import time

from suite import block_cipher as bc
from suite import hashing as h
from suite import public_key as pk
from suite.key_management import derive_key


def timeit(fn, repeat=5):
    """Best-of-N wall time in seconds."""
    best = float("inf")
    for _ in range(repeat):
        start = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - start)
    return best


def fmt_size(n):
    return f"{n // 1024} KB" if n < 1_048_576 else f"{n // 1_048_576} MB"


rows = []
key = bc.generate_key()

# Symmetric cipher and hashing vs. data size
for size in (1_024, 65_536, 1_048_576, 10_485_760):
    data = os.urandom(size)
    blob = bc.encrypt(key, data)
    mb = size / 1_048_576
    for name, fn in (
        ("AES-256-GCM encrypt", lambda: bc.encrypt(key, data)),
        ("AES-256-GCM decrypt", lambda: bc.decrypt(key, blob)),
        ("SHA-256", lambda: h.sha256(data)),
        ("HMAC-SHA256", lambda: h.hmac_sha256(key, data)),
    ):
        t = timeit(fn)
        rows.append((name, fmt_size(size), f"{t * 1000:.3f} ms", f"{mb / t:.1f} MB/s"))

# RSA key generation
for bits in (2048, 3072):
    t = timeit(lambda: pk.generate_keypair(bits), repeat=3)
    rows.append((f"RSA-{bits} keygen", "-", f"{t * 1000:.1f} ms", "-"))

# RSA-2048 operations
priv, pub = pk.generate_keypair(2048)
wrapped = pk.rsa_encrypt(pub, key)
sig = pk.sign(priv, b"msg")
for name, fn in (
    ("RSA-2048 encrypt (32 B key)", lambda: pk.rsa_encrypt(pub, key)),
    ("RSA-2048 decrypt", lambda: pk.rsa_decrypt(priv, wrapped)),
    ("RSA-2048 sign", lambda: pk.sign(priv, b"msg")),
    ("RSA-2048 verify", lambda: pk.verify(pub, b"msg", sig)),
):
    rows.append((name, "-", f"{timeit(fn) * 1000:.3f} ms", "-"))

# Password hashing (slow on purpose)
t = timeit(lambda: derive_key("password", b"0" * 16), repeat=3)
rows.append(("scrypt password hash", "-", f"{t * 1000:.1f} ms", "-"))

# Output
print(f"{'Operation':30}{'Size':10}{'Time':14}{'Throughput'}")
print("-" * 66)
for r in rows:
    print(f"{r[0]:30}{r[1]:10}{r[2]:14}{r[3]}")

with open("benchmark_results.csv", "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(("operation", "size", "time", "throughput"))
    writer.writerows(rows)

print("\nSaved benchmark_results.csv")