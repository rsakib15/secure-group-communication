"""AES-256-GCM authenticated encryption (NIST SP 800-38D).

encrypt(key, nonce, plaintext, aad) -> (ciphertext, tag)
  * ciphertext hides the plaintext
  * the 16-byte tag detects ANY change to ciphertext or to `aad` (associated data:
    a header that is not secret but must not be altered, e.g. epoch and sender)
A (key, nonce) pair must never be used twice — the project guarantees this with
fresh one-time keys (key packages) and per-sender message counters (messages).
"""
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class DecryptionError(Exception):
    pass


def encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    assert len(key) == 32 and len(nonce) == 12
    out = AESGCM(key).encrypt(nonce, plaintext, aad)
    return out[:-16], out[-16:]


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12 or len(tag) != 16:
        raise DecryptionError("bad key, nonce or tag length")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext + tag, aad)
    except InvalidTag as e:
        raise DecryptionError("ciphertext or header was modified (tag check failed)") from e
