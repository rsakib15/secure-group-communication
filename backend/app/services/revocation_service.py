"""Revocation service (design §2.10–2.11): what the RELAY does when an epoch changes.

Revocation itself is Alice's decision: she signs a new epoch state in which the member's
status is "revoked", and she creates a fresh K_{e+1} that she never sends to that member.
When that epoch is ACTIVATED the relay must cut off everything from the old epoch:
    * sessions logged into an older epoch are closed (the member must log in again,
      and a revoked member's login fails check 2)
    * sessions that logged into the staged epoch in advance become chat sessions
    * old key-delivery requests are dropped
"""
from app.models.group import EpochState
from app.services.authentication_service import AuthenticationService
from app.services.key_service import KeyService


class RevocationService:
    def __init__(self, auth: AuthenticationService, keys: KeyService):
        self.auth = auth
        self.keys = keys

    def on_activation(self, new_state: EpochState) -> dict:
        closed = upgraded = 0
        for token, s in list(self.auth.sessions.items()):
            if s.epoch < new_state.epoch:
                del self.auth.sessions[token]
                closed += 1
            elif s.epoch == new_state.epoch and s.epoch_hash == new_state.hash and s.key_only:
                s.key_only = False
                upgraded += 1
        self.keys.drop_epochs_before(new_state.epoch)
        return {"closed_sessions": closed, "upgraded_sessions": upgraded,
                "revoked_members": [m.handle for m in new_state.members.values() if not m.is_active]}
