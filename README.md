# Secure Communication Suite

CSE461 Cryptography and Security, Fall 2026, Ain Shams University.
A Python application that secures a client-server chat and file transfer using AES, RSA, SHA-256, password-protected key storage, and authentication.

## Team

| Member | IDs |
|---|---|
| Kevin David | 23P0160 |
| Ahmed Sameh | 23P0 |
| Lara Sherif | 23P0 |
| Farida Sherif | 23P0 |
| Ahmed Hesham | 23P0 |
| Fady Osama | 23P0 |

## Features

| Module | File | What it does |
|---|---|---|
| Block cipher | `suite/block_cipher.py` | AES-256-GCM authenticated encryption (random nonce per message) |
| Public key | `suite/public_key.py` | RSA-2048: OAEP encryption, PSS signatures |
| Hashing | `suite/hashing.py` | SHA-256, HMAC-SHA256, file hashing, integrity checks |
| Key management | `suite/key_management.py` | Session key generation, RSA key wrapping, private keys encrypted at rest (scrypt + AES-GCM) |
| Authentication | `suite/authentication.py` | Salted scrypt password hashes (SQLite), signed challenge-response |
| Secure channel | `suite/secure_channel.py` | Handshake plus encrypted, replay-protected framed messaging over TCP |
| File transfer | `suite/file_transfer.py` | Chunked encrypted transfer with SHA-256 verification |
| Encryption worker | `suite/worker.py` | Background thread that encrypts messages from a queue |
| Services | `services/` | Chat server, client, user registration |
| CLI | `cli.py` | Menu covering every feature |

## Requirements

- Python 3.10+
- Packages: see `requirements.txt` (`pycryptodome`, `pytest`)

> Do **not** install `pycrypto`. It uses the same `Crypto` package name and conflicts with `pycryptodome`.

## Setup

```
python -m venv .venv
.venv\Scripts\activate          # Windows
source .venv/bin/activate       # Linux / macOS
pip install -r requirements.txt
```

## Run the tests

```
python -m pytest
```

## Quick start: CLI

```
python cli.py
```

Pick an option from the menu: generate keys, encrypt and decrypt, wrap session keys, sign and verify, hash files, register and log in, or start the server and client.

## Secure chat and file transfer

Run everything from the project root.

**1. Register a user (on the server machine)**
```
python -m services.register
```
This creates `data/users.db` and `data/<username>_priv.bin` (the private key, encrypted with the user's password). Usernames are 1-32 letters, digits or `_`. The name `server` is reserved, and existing keys are never overwritten.

**2. Start the server**
```
python -m services.server
```
On first start it asks for a password and creates `data/server_priv.bin` and `data/server_pub.pem`. The server listens on port 5000.

**3. Connect a client**
```
python -m services.client [server_host]
```
The host defaults to `127.0.0.1`. Commands inside the client:

- Type a message to broadcast it to the other connected users.
- `/send <path>` sends a file to the server. It is stored in `data/received/<username>/` after its SHA-256 is verified.
- `/quit` exits.

**Using a different machine:** the client needs two files in its own `data/` folder:
`data/<username>_priv.bin` (from registration) and `data/server_pub.pem` (from the server). Copy them over a trusted channel. This is the out-of-band enrollment step.

## Security design

**Handshake**
1. Client sends its username, and the server replies with a random challenge.
2. Client sends a session key wrapped with the server's RSA public key (OAEP), plus an RSA-PSS signature over `challenge || wrapped key`. This authenticates the client and prevents key swapping.
3. Server proves it holds its private key by sending `READY` encrypted under the session key.
4. Client sends its password inside the encrypted channel. Server checks it against the scrypt hash and replies `OK` or `FAIL`.

**Channel**
- Every message is AES-256-GCM encrypted. Nonces are random, and the 16-byte tag authenticates the content.
- The AAD contains a role byte and a per-direction message counter, which stops replay, reordering and reflection of messages.
- Frames are length-prefixed and size-limited.

**Storage**
- Private keys are encrypted with a scrypt-derived key. They are never stored in plaintext.
- Passwords are stored as salted scrypt hashes and compared in constant time.

**File transfer**
- The sender includes a SHA-256 in the header. The receiver recomputes it, and mismatched files are deleted.
- Filenames are reduced to their base name (blocks path traversal), and the size is capped at 50 MB.

## Project structure

```
secure_comm_suite/
├── cli.py                  # menu-driven entry point
├── benchmark.py            # performance measurements
├── requirements.txt
├── pytest.ini
├── suite/                  # cryptographic modules (see table above)
├── services/               # server.py, client.py, register.py
├── tests/                  # unit and integration tests
├── data/                   # keys, user DB, received files (git-ignored)
└── docs/                   # SRS, design documents, report
```

## Benchmarks

```
python benchmark.py
```
Prints a results table and writes `benchmark_results.csv`.

## Known limitations

- No forward secrecy: the session key is RSA-wrapped, not an ephemeral Diffie-Hellman exchange.
- Enrollment and server public key distribution are manual (no certificate authority).
- No rate limiting on login attempts and no limit on concurrent connections.
- Received files are stored unencrypted on the server.
- Built for a course project. It has not been independently audited.


