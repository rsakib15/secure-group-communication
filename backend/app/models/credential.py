"""Credential: Alice's signed "membership card" (design §2.4).

    body = Enc("pgc/v1/credential", G, ID, pk, level, serial, handle)
    sig  = Sign(Alice's key, body)
    d    = SHA-256(Enc(body, sig))      <- the credential digest stored in the registry

A new serial is used every time Alice reissues a credential (e.g. level change), so an
old credential no longer matches the registry and is rejected.
"""
from dataclasses import dataclass

from app.core import signatures
from app.core.encoding import U8, U64, decode, enc, expect
from app.core.security import LABEL_CREDENTIAL
from app.utils.hashing import sha256
from app.utils.validators import ValidationError, require32


@dataclass
class Credential:
    group_id: bytes
    account_id: bytes
    public_key: bytes
    level: int        # authorization level 1, 2 or 3
    serial: int
    handle: str
    body: bytes = b""
    signature: bytes = b""

    @property
    def digest(self) -> bytes:
        return credential_digest(self.body, self.signature)


def credential_body(group_id, account_id, public_key, level, serial, handle) -> bytes:
    return enc(LABEL_CREDENTIAL, group_id, account_id, public_key, U8(level), U64(serial), handle)


def credential_digest(body: bytes, signature: bytes) -> bytes:
    return sha256(enc(body, signature))


def issue_credential(admin_private_key: bytes, group_id, account_id, public_key, level, serial, handle) -> Credential:
    """Alice only."""
    body = credential_body(group_id, account_id, public_key, level, serial, handle)
    return Credential(group_id, account_id, public_key, level, serial, handle, body,
                      signatures.sign(admin_private_key, body))


def parse_credential(group_id: bytes, admin_public_key: bytes, body: bytes, signature: bytes) -> Credential:
    if not signatures.verify(admin_public_key, body, signature):
        raise ValidationError("credential is not signed by the administrator")
    t = expect(decode(body), [str, bytes, bytes, bytes, U8, U64, str], LABEL_CREDENTIAL)
    if t[1] != group_id or int(t[4]) not in (1, 2, 3):
        raise ValidationError("credential for another group or invalid level")
    return Credential(t[1], require32(t[2]), require32(t[3]), int(t[4]), int(t[5]), t[6], body, signature)
