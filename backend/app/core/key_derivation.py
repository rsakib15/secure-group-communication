"""HKDF-SHA256 (RFC 5869) — turns one secret into separate keys for separate jobs.

Used twice:
  * wrapping key   = HKDF(DH shared secret, salt, context)   -> locks one key package
  * message key    = HKDF(K_e, s_e, "message-key" | sender) -> one key per sender per epoch
The `info` (context) bytes make keys for different purposes unrelated to each other.
"""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def hkdf(secret: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(secret)
