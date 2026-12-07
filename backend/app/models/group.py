"""Group configuration and the signed EPOCH STATE (design §2.4, §2.10).

GroupConfig (group.json) is distributed to everyone OUT OF BAND (not via the relay):
    G   = random group id
    pkA = Alice's public signing key  (clients pin this; the relay cannot swap it)

Epoch state B_e — Alice signs one per epoch:
    Enc("pgc/v1/state", G, e, h_prev, s_e, policy, registry)
    policy = {operation: threshold t}  (direct-policy: issued level must be >= t)
    h_e = SHA-256(B_e)          (the next epoch stores h_e as its h_prev -> a hash chain)

Epoch change = three signed records:  FREEZE e  ->  STAGE B_{e+1}  ->  ACTIVATE e+1
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field

from app.core import signatures
from app.core.encoding import U8, U64, decode, enc, expect
from app.core.security import LABEL_ACTIVATE, LABEL_FREEZE, LABEL_STATE, SUITE
from app.models.membership import Membership
from app.utils.hashing import sha256
from app.utils.validators import ValidationError, require32


@dataclass
class GroupConfig:
    group_id: bytes
    admin_public_key: bytes
    suite: str = SUITE

    def to_json(self) -> dict:
        return {"group_id": self.group_id.hex(), "admin_public_key": self.admin_public_key.hex(),
                "suite": self.suite}

    @staticmethod
    def from_json(d: dict) -> "GroupConfig":
        return GroupConfig(bytes.fromhex(d["group_id"]), bytes.fromhex(d["admin_public_key"]),
                           d.get("suite", SUITE))

    @staticmethod
    def load(deploy_dir: str) -> "GroupConfig":
        with open(os.path.join(deploy_dir, "group.json")) as f:
            return GroupConfig.from_json(json.load(f))


@dataclass
class EpochState:
    group_id: bytes
    epoch: int
    prev_hash: bytes                 # h_{e-1}
    epoch_salt: bytes                # s_e (public, used in key derivation)
    policy: dict                     # op -> threshold t
    members: dict = field(default_factory=dict)  # account_id -> Membership
    body: bytes = b""
    signature: bytes = b""

    @property
    def hash(self) -> bytes:
        return sha256(self.body)

    def member(self, account_id: bytes) -> Membership | None:
        return self.members.get(account_id)

    def active_member(self, account_id: bytes) -> Membership | None:
        m = self.members.get(account_id)
        return m if m is not None and m.is_active else None

    def encode(self) -> bytes:
        policy = tuple((op, U8(t)) for op, t in sorted(self.policy.items()))
        registry = tuple(self.members[k].to_tuple() for k in sorted(self.members))
        return enc(LABEL_STATE, self.group_id, U64(self.epoch), self.prev_hash, self.epoch_salt,
                   policy, registry)


def sign_state(admin_private_key: bytes, state: EpochState) -> EpochState:
    """Alice only: fill in body + signature."""
    state.body = state.encode()
    state.signature = signatures.sign(admin_private_key, state.body)
    return state


def parse_state(cfg: GroupConfig, body: bytes, signature: bytes) -> EpochState:
    """Verify Alice's signature and decode. Everyone runs this before trusting a state."""
    if not signatures.verify(cfg.admin_public_key, body, signature):
        raise ValidationError("epoch state is not signed by the administrator")
    t = expect(decode(body), [str, bytes, U64, bytes, bytes, tuple, tuple], LABEL_STATE)
    if t[1] != cfg.group_id:
        raise ValidationError("epoch state for another group")
    policy = {}
    for op, thr in (expect(p, [str, U8]) for p in t[5]):
        if int(thr) not in (1, 2, 3):
            raise ValidationError("invalid policy threshold")
        policy[op] = int(thr)
    members = {}
    for row in t[6]:
        m = Membership.from_tuple(row)
        members[m.account_id] = m
    st = EpochState(t[1], int(t[2]), require32(t[3]), require32(t[4]), policy, members, body, signature)
    if st.encode() != body:
        raise ValidationError("epoch state is not canonical (unsorted registry?)")
    return st


# ---- freeze / activation records (design §2.10) ---------------------------------
def freeze_body(group_id, epoch, epoch_hash, transition_id) -> bytes:
    """'Stop accepting messages in epoch e; next is e+1.'"""
    return enc(LABEL_FREEZE, group_id, U64(epoch), epoch_hash, U64(epoch + 1), transition_id)


def activate_body(group_id, new_epoch, new_hash, transition_id) -> bytes:
    """'Epoch e+1 with hash h_{e+1} is now the active epoch.'"""
    return enc(LABEL_ACTIVATE, group_id, U64(new_epoch), new_hash, transition_id)


def parse_freeze(cfg: GroupConfig, body: bytes, signature: bytes) -> dict:
    if not signatures.verify(cfg.admin_public_key, body, signature):
        raise ValidationError("freeze record not signed by the administrator")
    t = expect(decode(body), [str, bytes, U64, bytes, U64, bytes], LABEL_FREEZE)
    if t[1] != cfg.group_id or int(t[4]) != int(t[2]) + 1:
        raise ValidationError("invalid freeze record")
    return {"epoch": int(t[2]), "hash": t[3], "target": int(t[4]), "transition_id": require32(t[5])}


def parse_activate(cfg: GroupConfig, body: bytes, signature: bytes) -> dict:
    if not signatures.verify(cfg.admin_public_key, body, signature):
        raise ValidationError("activation record not signed by the administrator")
    t = expect(decode(body), [str, bytes, U64, bytes, bytes], LABEL_ACTIVATE)
    if t[1] != cfg.group_id:
        raise ValidationError("invalid activation record")
    return {"epoch": int(t[2]), "hash": require32(t[3]), "transition_id": require32(t[4])}
