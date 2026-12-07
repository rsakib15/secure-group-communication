"""Registry entry: one row of the signed member list (design §2.4, M_e).

    (ID, pk, level, serial, credential digest, status, handle)

status is "active" or "revoked". A credential is accepted only if it matches the
CURRENT row exactly: same key, same level, same serial, same digest, status active.
"""
from dataclasses import dataclass, replace

from app.core.encoding import U8, U64, expect
from app.core.security import ACTIVE, REVOKED
from app.models.credential import Credential
from app.utils.validators import ValidationError, require32


@dataclass(frozen=True)
class Membership:
    account_id: bytes
    public_key: bytes
    level: int
    serial: int
    credential_digest: bytes
    status: str
    handle: str

    @property
    def is_active(self) -> bool:
        return self.status == ACTIVE

    def revoked(self) -> "Membership":
        return replace(self, status=REVOKED)

    def to_tuple(self):
        return (self.account_id, self.public_key, U8(self.level), U64(self.serial),
                self.credential_digest, self.status, self.handle)

    @staticmethod
    def from_tuple(t) -> "Membership":
        expect(t, [bytes, bytes, U8, U64, bytes, str, str])
        m = Membership(require32(t[0]), require32(t[1]), int(t[2]), int(t[3]), require32(t[4]), t[5], t[6])
        if m.level not in (1, 2, 3) or m.status not in (ACTIVE, REVOKED):
            raise ValidationError("invalid registry entry")
        return m

    @staticmethod
    def from_credential(c: Credential) -> "Membership":
        return Membership(c.account_id, c.public_key, c.level, c.serial, c.digest, ACTIVE, c.handle)


def credential_matches(cred: Credential, entry: Membership | None) -> bool:
    """The exact-match rule used at every login and every key delivery."""
    return (entry is not None and entry.is_active and entry.account_id == cred.account_id
            and entry.public_key == cred.public_key and entry.level == cred.level
            and entry.serial == cred.serial and entry.credential_digest == cred.digest)
