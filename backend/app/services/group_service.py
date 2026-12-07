"""Group service: keeps track of the signed epoch states.

    active  = the epoch everyone chats in
    staged  = the next epoch, published but not active yet (during a transition)
    frozen  = set between FREEZE and ACTIVATE; no messages accepted while frozen

The relay verifies Alice's signature on every state it stores, but it cannot
create or change states (it does not have Alice's key).
"""
from app.core.security import ZERO32
from app.database.repositories.state_repository import StateRepository
from app.models.group import EpochState, GroupConfig, parse_state
from app.services.errors import RelayError
from app.utils.validators import b64e


class GroupService:
    def __init__(self, cfg: GroupConfig, states: StateRepository):
        self.cfg = cfg
        self.repo = states
        status = states.get_status()
        self.active: EpochState | None = self._load(status["active_epoch"])
        self.staged: EpochState | None = self._load(status["staged_epoch"])
        self.frozen: dict | None = status["frozen"]

    def _load(self, epoch):
        if epoch is None:
            return None
        body, sig = self.repo.get_state(epoch)
        return parse_state(self.cfg, body, sig)

    def require_active(self) -> EpochState:
        if self.active is None:
            raise RelayError(409, "group-not-initialized")
        return self.active

    def publish_genesis(self, body: bytes, signature: bytes):
        """First epoch (e = 1, empty member list, all-zero previous hash)."""
        if self.active is not None:
            raise RelayError(409, "already-initialized")
        st = parse_state(self.cfg, body, signature)
        if st.epoch != 1 or st.prev_hash != ZERO32:
            raise RelayError(400, "bad-genesis-state")
        self.repo.save_state(1, body, signature, st.hash)
        self.repo.set_status(active_epoch=1, staged_epoch=None, frozen=None)
        self.active = st

    def target_for_login(self, epoch: int, epoch_hash: bytes | None = None):
        """Which state a login may target: the active one (if not frozen) or the staged one."""
        if self.active and epoch == self.active.epoch and not self.frozen and \
                (epoch_hash is None or epoch_hash == self.active.hash):
            return self.active, False
        if self.staged and epoch == self.staged.epoch and (epoch_hash is None or epoch_hash == self.staged.hash):
            return self.staged, True  # True = key-only session until activation
        return None, False

    def chain_since(self, epoch: int) -> dict:
        """Everything a client needs to verify the state chain from `epoch` onward."""
        freeze = None
        if self.frozen:
            rec = self.repo.get_record("freeze", self.frozen["epoch"])
            freeze = {"body": b64e(rec["body"]), "signature": b64e(rec["signature"])}
        return {
            "states": [{"epoch": d["_id"], "body": b64e(d["body"]), "signature": b64e(d["signature"])}
                       for d in self.repo.states_after(epoch)],
            "activations": [{"epoch": d["epoch"], "body": b64e(d["body"]), "signature": b64e(d["signature"])}
                            for d in self.repo.records_after("activate", epoch)],
            "freeze": freeze,
            "active_epoch": self.active.epoch if self.active else None,
            "staged_epoch": self.staged.epoch if self.staged else None,
        }

    def status(self) -> dict:
        return {"active_epoch": self.active.epoch if self.active else None,
                "staged_epoch": self.staged.epoch if self.staged else None,
                "frozen": self.frozen is not None,
                "active_members": sum(m.is_active for m in self.active.members.values()) if self.active else 0}
