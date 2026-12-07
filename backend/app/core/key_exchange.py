"""X25519 Diffie-Hellman (RFC 7748) — used only for epoch-key delivery (design §2.8).

The member creates a fresh key pair (x, X) for each login and sends X.
Alice creates her own fresh pair (a, A). Both sides compute the SAME shared secret:
    shared = DH(a, X) = DH(x, A)
The relay sees X and A but cannot compute the shared secret.
"""
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

_RAW = serialization.Encoding.Raw


class KeyExchangeError(Exception):
    pass


def generate_keypair() -> tuple[bytes, bytes]:
    sk = X25519PrivateKey.generate()
    return (sk.private_bytes(_RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption()),
            sk.public_key().public_bytes(_RAW, serialization.PublicFormat.Raw))


def shared_secret(my_private: bytes, their_public: bytes) -> bytes:
    if len(their_public) != 32:
        raise KeyExchangeError("bad X25519 public key")
    try:
        z = X25519PrivateKey.from_private_bytes(my_private).exchange(X25519PublicKey.from_public_bytes(their_public))
    except ValueError as e:  # the library refuses low-order points
        raise KeyExchangeError("invalid X25519 public key") from e
    if z == bytes(32):
        raise KeyExchangeError("all-zero shared secret rejected")
    return z
