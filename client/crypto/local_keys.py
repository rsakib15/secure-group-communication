"""Key generation that happens on the user's own computer. Private keys never leave it."""
from app.core import signatures
from app.core.security import random_bytes


def new_member_identity() -> dict:
    """A pseudonymous identity: Ed25519 key pair + random 32-byte account id (no real name)."""
    private_key, public_key = signatures.generate_keypair()
    return {"private_key": private_key.hex(), "public_key": public_key.hex(),
            "account_id": random_bytes(32).hex()}


def new_admin_identity() -> tuple[bytes, bytes]:
    """Alice's long-term signing key pair."""
    return signatures.generate_keypair()


def new_epoch_secrets() -> tuple[bytes, bytes]:
    """(K_e, s_e): a fresh, independent group key and public salt for a new epoch.
    K_e is NOT derived from the old key — so a removed member's old key says nothing about it."""
    return random_bytes(32), random_bytes(32)
