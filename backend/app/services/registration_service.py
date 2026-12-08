"""Registration service (design §2.4): new users ask to join; Alice decides.

1. user  -> POST /register/challenge          relay returns a one-use challenge
2. user  -> POST /register  (signed request)  relay checks proof of possession
3. Alice reads pending requests, approves some (that happens on HER computer,
   and becomes a new epoch via epoch_service), or rejects them.
"""

import time

from app.core.security import random_bytes
from app.database.repositories.registration_repository import (
    CredentialRepository,
    RegistrationRepository,
)
from app.models.user import parse_registration
from app.services.errors import RelayError
from app.services.group_service import GroupService
from app.utils.validators import ValidationError, b64e

CHALLENGE_LIFETIME = 600  # seconds


class RegistrationService:
    def __init__(
        self,
        groups: GroupService,
        registrations: RegistrationRepository,
        credentials: CredentialRepository,
    ):
        self.groups = groups
        self.regs = registrations
        self.creds = credentials
        self.challenges: dict[bytes, float] = (
            {}
        )  # challenge -> expiry (in memory, one use)

    def new_challenge(self) -> bytes:
        now = time.monotonic()
        self.challenges = {c: exp for c, exp in self.challenges.items() if exp > now}
        if len(self.challenges) > 10_000:
            raise RelayError(429, "too-many-pending-challenges")
        c = random_bytes(32)
        self.challenges[c] = now + CHALLENGE_LIFETIME
        return c

    def submit(self, body: bytes, signature: bytes):
        try:
            req = parse_registration(self.groups.cfg.group_id, body, signature)
        except (ValidationError, ValueError) as e:
            raise RelayError(400, f"registration-invalid: {e}")
        expiry = self.challenges.pop(req.challenge, None)  # one use only
        if expiry is None or expiry < time.monotonic():
            raise RelayError(400, "registration-challenge-invalid")
        active = self.groups.active
        if (active and req.account_id in active.members) or self.regs.get(
            req.account_id
        ):
            raise RelayError(409, "account-id-taken")
        self.regs.add(req.account_id, req.handle, body, signature)

    def status(self, account_id: bytes) -> str:
        doc = self.regs.get(account_id)
        if doc is None:
            raise RelayError(404, "unknown-account")
        if doc["status"] != "approved":
            return doc["status"]
        entry = self.groups.active.member(account_id) if self.groups.active else None
        if entry is None:
            return "approved-pending-activation"
        return "approved" if entry.is_active else "revoked"

    def credential(self, account_id: bytes) -> dict:
        doc = self.creds.get(account_id)
        if doc is None:
            raise RelayError(404, "no-credential-yet")
        return {"body": b64e(doc["body"]), "signature": b64e(doc["signature"])}

    def pending(self) -> list[dict]:
        return [
            {"body": b64e(d["body"]), "signature": b64e(d["signature"])}
            for d in self.regs.by_status("pending")
        ]

    def reject(self, account_id: bytes):
        self.regs.set_status(account_id, "rejected", only_if="pending")
