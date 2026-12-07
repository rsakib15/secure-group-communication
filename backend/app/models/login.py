"""Login context chi (design §2.5, direct-policy mode) — what a member signs to log in.

    chi = (G, e, h_e, ID, pk, d, op, t, nu, sid, X)

      e, h_e   which signed epoch state the member is logging into
      d        digest of the member's current credential
      op, t    the operation and the threshold the member expects (from the signed policy)
      nu, sid  the relay's one-use challenge and session id
      X        a fresh X25519 public key, used for this login's key delivery

Because EVERYTHING is in one signed object, the relay or an attacker cannot take a
signature from one login and reuse it for another epoch, operation or key delivery.
"""
from dataclasses import dataclass

from app.core.encoding import U8, U64, decode, enc, expect
from app.core.security import LABEL_LOGIN
from app.utils.validators import ValidationError, require32


@dataclass
class LoginContext:
    group_id: bytes
    epoch: int
    epoch_hash: bytes
    account_id: bytes
    public_key: bytes
    credential_digest: bytes
    op: str
    threshold: int
    challenge: bytes     # nu
    session_id: bytes    # sid
    dh_public: bytes     # X

    def chi(self) -> tuple:
        return (self.group_id, U64(self.epoch), self.epoch_hash, self.account_id, self.public_key,
                self.credential_digest, self.op, U8(self.threshold),
                self.challenge, self.session_id, self.dh_public)

    def body(self) -> bytes:
        return enc(LABEL_LOGIN, self.chi())


def parse_login(body: bytes) -> LoginContext:
    t = expect(decode(body), [str, tuple], LABEL_LOGIN)
    c = expect(t[1], [bytes, U64, bytes, bytes, bytes, bytes, str, U8, bytes, bytes, bytes])
    ctx = LoginContext(c[0], int(c[1]), require32(c[2]), require32(c[3]), require32(c[4]), require32(c[5]),
                       c[6], int(c[7]), require32(c[8]), require32(c[9]), require32(c[10]))
    if ctx.body() != body:
        raise ValidationError("login body is not canonical")
    return ctx
