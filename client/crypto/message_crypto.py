"""Message encryption on the member's side (design §2.9).

Sending:   reserve counter (saved to disk FIRST) -> encrypt -> sign -> outbox -> relay
Receiving: verify signature -> decrypt -> check the counter is new for this sender

PAYLOADS. The encrypted plaintext is a small JSON object, so the group can also carry
end-to-end protected PRESENCE notices ("bob logged in / logged out"):
    {"type": "text", "text": "hello"}
    {"type": "presence", "event": "online" | "offline", "reason": "login" | "logout" | "idle"}
Presence notices are signed and encrypted exactly like chat messages: the relay cannot
read them or forge them, so it does not learn who is online.
"""
import json

from app.core.encryption import DecryptionError
from app.models.group import EpochState
from app.models.message import build_envelope, open_envelope
from app.utils.validators import ValidationError


class MessageRejected(Exception):
    pass


def text_payload(text: str) -> str:
    return json.dumps({"type": "text", "text": text})


def presence_payload(event: str, reason: str) -> str:
    assert event in ("online", "offline")
    return json.dumps({"type": "presence", "event": event, "reason": reason})


def decode_payload(plain: str) -> dict:
    try:
        obj = json.loads(plain)
        if isinstance(obj, dict) and obj.get("type") in ("text", "presence"):
            return obj
    except ValueError:
        pass
    return {"type": "text", "text": plain}


def reserve_counter(store, epoch: int) -> int:
    """Take the next counter for this epoch and SAVE it before using it.
    If we crash afterwards, that counter is skipped — skipping is safe, reusing is not."""
    counters = store["counters"]
    c = counters.get(str(epoch), 0)
    counters[str(epoch)] = c + 1
    store.save()
    return c


def encrypt_message(state: EpochState, epoch_key: bytes, private_key: bytes, account_id: bytes,
                    counter: int, payload: str) -> tuple[bytes, bytes]:
    return build_envelope(state, epoch_key, private_key, account_id, counter, payload)


def decrypt_message(state: EpochState, epoch_key: bytes, envelope: bytes, signature: bytes,
                    seen_counters: dict) -> tuple[dict, bool]:
    """Returns (message dict, is_new). Duplicates/replays (counter not higher than before) -> is_new False."""
    try:
        hdr, plain = open_envelope(state, epoch_key, envelope, signature)
    except (ValidationError, DecryptionError, ValueError) as e:
        raise MessageRejected(str(e)) from e
    key = f"{hdr.epoch}:{hdr.sender.hex()}"
    if hdr.counter <= seen_counters.get(key, -1):
        return {}, False
    seen_counters[key] = hdr.counter
    sender = state.members[hdr.sender]
    payload = decode_payload(plain)
    msg = {"sender": hdr.sender.hex(), "handle": sender.handle, "level": sender.level, "counter": hdr.counter}
    if payload["type"] == "presence":
        verb = "logged in" if payload["event"] == "online" else (
            "was logged out after 5 minutes idle" if payload.get("reason") == "idle" else "logged out")
        return {**msg, "kind": "presence", "event": payload["event"], "reason": payload.get("reason"),
                "text": f"{sender.handle} {verb}"}, True
    return {**msg, "kind": "msg", "text": str(payload.get("text", ""))}, True
