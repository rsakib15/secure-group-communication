"""Epoch service (design §2.10): the relay side of an epoch change.

Alice changes membership (admit / revoke / level change / policy change) in three
signed steps. The relay checks each step and stores it:

    FREEZE   e    -> stop accepting messages in epoch e
    STAGE    e+1  -> store Alice's signed state B_{e+1} (must point to h_e) + new credentials;
                     members may already log in to e+1 and receive K_{e+1} ("key-only")
    ACTIVATE e+1  -> e+1 becomes the active epoch; old sessions are closed

Each step is idempotent, so if Alice's app crashes she can simply repeat it.
"""

from app.models.credential import parse_credential
from app.models.group import parse_activate, parse_freeze, parse_state
from app.services.errors import RelayError
from app.services.group_service import GroupService
from app.services.revocation_service import RevocationService
from app.utils.validators import ValidationError


class EpochService:
    def __init__(
        self,
        groups: GroupService,
        registrations,
        credentials,
        revocation: RevocationService,
    ):
        self.groups = groups
        self.repo = groups.repo
        self.registrations = registrations
        self.credentials = credentials
        self.revocation = revocation

    def freeze(self, body: bytes, signature: bytes):
        try:
            fr = parse_freeze(self.groups.cfg, body, signature)
        except ValidationError as e:
            raise RelayError(400, str(e))
        tid = fr["transition_id"].hex()
        if self.groups.frozen:
            if self.groups.frozen["transition_id"] == tid:
                return  # repeated step
            raise RelayError(409, "another-transition-in-progress")
        active = self.groups.require_active()
        if fr["epoch"] != active.epoch or fr["hash"] != active.hash:
            raise RelayError(409, "freeze-does-not-match-active-epoch")
        self.repo.save_record("freeze", fr["epoch"], body, signature)
        self.groups.frozen = {
            "epoch": fr["epoch"],
            "target": fr["target"],
            "transition_id": tid,
        }
        self.repo.set_status(frozen=self.groups.frozen)

    def stage(
        self,
        transition_id: str,
        body: bytes,
        signature: bytes,
        credentials: list[tuple[bytes, bytes]],
    ):
        cfg = self.groups.cfg
        if (
            not self.groups.frozen
            or self.groups.frozen["transition_id"] != transition_id
        ):
            raise RelayError(409, "not-frozen-for-this-transition")
        try:
            st = parse_state(cfg, body, signature)
        except ValidationError as e:
            raise RelayError(400, str(e))
        if (
            st.epoch != self.groups.frozen["target"]
            or st.prev_hash != self.groups.active.hash
        ):
            raise RelayError(409, "state-does-not-extend-the-chain")
        if self.groups.staged is not None:
            if self.groups.staged.hash == st.hash:
                return
            raise RelayError(409, "different-state-already-staged")
        creds = []
        for cbody, csig in credentials:
            try:
                c = parse_credential(cfg.group_id, cfg.admin_public_key, cbody, csig)
            except ValidationError as e:
                raise RelayError(400, str(e))
            entry = st.member(c.account_id)
            if entry is None or entry.credential_digest != c.digest:
                raise RelayError(400, "credential-not-in-new-registry")
            creds.append(c)
        self.repo.save_state(st.epoch, body, signature, st.hash)
        for c in creds:
            self.credentials.put(c.account_id, c.body, c.signature)
            self.registrations.set_status(c.account_id, "approved")
        self.repo.set_status(staged_epoch=st.epoch)
        self.groups.staged = st

    def activate(self, body: bytes, signature: bytes) -> dict:
        try:
            act = parse_activate(self.groups.cfg, body, signature)
        except ValidationError as e:
            raise RelayError(400, str(e))
        staged, frozen = self.groups.staged, self.groups.frozen
        if (
            staged is None
            or act["epoch"] != staged.epoch
            or act["hash"] != staged.hash
            or not frozen
            or frozen["transition_id"] != act["transition_id"].hex()
        ):
            raise RelayError(409, "activation-does-not-match-staged-state")
        self.repo.save_record("activate", act["epoch"], body, signature)
        self.repo.set_status(active_epoch=staged.epoch, staged_epoch=None, frozen=None)
        self.groups.active, self.groups.staged, self.groups.frozen = staged, None, None
        return {"epoch": staged.epoch, **self.revocation.on_activation(staged)}
