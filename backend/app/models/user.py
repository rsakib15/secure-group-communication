"""Registration request: what a new user sends to join (design §2.4).

The applicant creates their own Ed25519 key pair and a random 32-byte account ID,
then SIGNS the request with the new private key. The signature proves they really
hold the key ("proof of possession"). The one-use challenge stops replays.

    body = Enc("pgc/v1/register", G, ID, pk, handle, note, challenge)
"""
from dataclasses import dataclass

from app.core import signatures
from app.core.encoding import decode, enc, expect
from app.core.security import LABEL_REGISTER
from app.utils.validators import ValidationError, check_handle, require32


@dataclass
class RegistrationRequest:
    group_id: bytes
    account_id: bytes
    public_key: bytes
    handle: str      # pseudonymous display name, e.g. "bob"
    note: str        # optional message to Alice, e.g. "invited by Carl"
    challenge: bytes

    def body(self) -> bytes:
        return enc(LABEL_REGISTER, self.group_id, self.account_id, self.public_key,
                   self.handle, self.note, self.challenge)


def parse_registration(group_id: bytes, body: bytes, signature: bytes) -> RegistrationRequest:
    t = expect(decode(body), [str, bytes, bytes, bytes, str, str, bytes], LABEL_REGISTER)
    req = RegistrationRequest(t[1], require32(t[2], "account id"), require32(t[3], "public key"),
                              check_handle(t[4]), t[5], require32(t[6], "challenge"))
    if req.group_id != group_id:
        raise ValidationError("registration for a different group")
    if len(req.note) > 200:
        raise ValidationError("note too long")
    if not signatures.verify(req.public_key, body, signature):
        raise ValidationError("proof of possession failed (bad signature)")
    return req
