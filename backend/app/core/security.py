"""Shared security constants: domain labels, suite name, limits, random values.

DOMAIN LABELS: every signed or hashed object starts with its own label, so a
signature made for one purpose (e.g. a chat message) can never be reused as a
signature for another purpose (e.g. a login).
"""
import os
import secrets

SUITE = "Ed25519 / X25519 / HKDF-SHA256 / AES-256-GCM"

LABEL_REGISTER = "pgc/v1/register"
LABEL_CREDENTIAL = "pgc/v1/credential"
LABEL_STATE = "pgc/v1/state"
LABEL_FREEZE = "pgc/v1/freeze"
LABEL_ACTIVATE = "pgc/v1/activate"
LABEL_LOGIN = "pgc/v1/login"
LABEL_WRAP = "pgc/v1/wrap"
LABEL_KEY_CONTEXT = "pgc/v1/key-context"
LABEL_EPOCH_SECRET = "pgc/v1/epoch-secret"
LABEL_KEY_ACK = "pgc/v1/key-ack"
LABEL_MESSAGE = "pgc/v1/message"
LABEL_MESSAGE_KEY = "pgc/v1/message-key"
LABEL_ADMIN_LOGIN = "pgc/v1/admin-login"

ZERO32 = bytes(32)
CHALLENGE_TTL_SECONDS = 60
MAX_MESSAGE_BYTES = 64 * 1024
MAX_COUNTER = 1 << 32           # rekey before a sender reaches 2^32 messages in one epoch

# Access policy (design §2.5.1, direct policy): operation -> threshold t.
# A login for `op` is allowed only if the level on the member's Alice-signed credential is >= t.
OP_CHAT = "chat"
DEFAULT_POLICY = {
    OP_CHAT: 1,              # every member (level 1, 2 or 3) may chat
    "policy-check-2": 2,     # demonstration operations for the access-policy check
    "policy-check-3": 3,
}

ACTIVE, REVOKED = "active", "revoked"


def random_bytes(n: int = 32) -> bytes:
    return os.urandom(n)


def new_token() -> str:
    """Random bearer token for a session (returned only after all login checks pass)."""
    return secrets.token_hex(32)
