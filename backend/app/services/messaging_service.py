"""Messaging service (design §2.9.3): the relay's checks before storing a message.

The relay CANNOT decrypt. It checks only what it can check without the key:
    * the session is a chat session in the ACTIVE epoch, and the epoch is not frozen
    * the header names this group / active epoch / sender of this session
    * the sender is active in the signed member list
    * the sender's signature over the whole envelope is valid
    * the counter is NEW: larger than the highest counter already accepted (replay protection)
An exact retry of an already-accepted envelope gets the same answer back (idempotent).
"""
from app.core import signatures
from app.core.encoding import EncodingError
from app.core.security import MAX_COUNTER
from app.database.repositories.message_repository import MessageRepository
from app.models.message import message_id, parse_envelope
from app.services.authentication_service import Session
from app.services.errors import RelayError
from app.services.group_service import GroupService
from app.utils.validators import ValidationError, b64e


class MessagingService:
    def __init__(self, groups: GroupService, messages: MessageRepository):
        self.groups = groups
        self.repo = messages

    def submit(self, s: Session, envelope: bytes, signature: bytes) -> dict:
        state = self.groups.require_active()
        if self.groups.frozen or s.epoch != state.epoch:
            raise RelayError(409, "epoch-frozen-or-stale")
        try:
            hdr = parse_envelope(envelope)
        except (EncodingError, ValidationError) as e:
            raise RelayError(400, f"bad-envelope: {e}")
        if hdr.group_id != state.group_id or hdr.epoch != state.epoch or hdr.epoch_hash != state.hash:
            raise RelayError(400, "wrong-epoch")
        if hdr.sender != s.account_id:
            raise RelayError(403, "sender-does-not-match-session")
        member = state.active_member(hdr.sender)
        if member is None:
            raise RelayError(403, "sender-not-active")
        if not signatures.verify(member.public_key, envelope, signature):
            raise RelayError(403, "bad-signature")
        if hdr.counter >= MAX_COUNTER:
            raise RelayError(400, "counter-out-of-range")

        mid = message_id(envelope, signature)
        previous = self.repo.find(hdr.epoch, hdr.sender, hdr.counter)
        if previous is not None:
            if previous["mid"] == mid:
                return {"seq": previous["seq"], "mid": mid.hex(), "duplicate": True}
            raise RelayError(409, "counter-conflict")
        if hdr.counter <= self.repo.last_counter(hdr.epoch, hdr.sender):
            raise RelayError(409, "replayed-counter")
        seq = self.repo.insert(hdr.epoch, hdr.sender, hdr.counter, mid, envelope, signature)
        self.repo.set_last_counter(hdr.epoch, hdr.sender, hdr.counter)
        return {"seq": seq, "mid": mid.hex(), "duplicate": False}

    def fetch(self, after: int) -> list[dict]:
        return [{"seq": d["seq"], "epoch": d["epoch"], "envelope": b64e(d["envelope"]),
                 "signature": b64e(d["signature"]), "created_at": d["created_at"]} for d in self.repo.after(after)]
