class CryptoError(Exception): ...            # base class for all crypto errors
class DecryptionError(CryptoError): ...      # bad tag / wrong key / tampered
class AuthError(CryptoError): ...            # bad login / bad signature
class KeyStoreError(CryptoError): ...        # wrong password / missing key
class ProtocolError(CryptoError): ...        # malformed frame / replay