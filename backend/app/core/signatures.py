"""Ed25519 digital signatures (RFC 8032) — used for:
  * Alice signing credentials, epoch states, freeze/activation records, key packages
  * members signing registration requests, login contexts and every chat message

A signature proves WHO created some bytes and that they were not changed.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.utils.hashing import sha256

_RAW = serialization.Encoding.Raw


def generate_keypair() -> tuple[bytes, bytes]:
    """Returns (private_key, public_key), 32 bytes each."""
    sk = Ed25519PrivateKey.generate()
    return (sk.private_bytes(_RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption()),
            sk.public_key().public_bytes(_RAW, serialization.PublicFormat.Raw))


def public_key_of(private_key: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(private_key).public_key().public_bytes(
        _RAW, serialization.PublicFormat.Raw)


def sign(private_key: bytes, message: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(private_key).sign(message)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True only if `signature` is a valid signature of `message` under `public_key`."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def fingerprint(public_key: bytes) -> str:
    """Short human-readable key fingerprint, e.g. 'a1b2:c3d4:e5f6:...' (for the UI)."""
    h = sha256(b"pgc/v1/fingerprint" + public_key).hex()[:20]
    return ":".join(h[i:i + 4] for i in range(0, 20, 4))
