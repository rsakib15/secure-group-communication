"""Chat message envelope (design §2.9).

Sender (counter c is unique per sender per epoch):
    k_msg = HKDF(K_e, s_e, Enc("message-key", G, e, h_e, sender_ID))    one key per sender
    N     = c as 12 bytes                                                nonce never repeats
    H     = Enc("pgc/v1/message", G, e, h_e, sender_ID, c, N)            public header
    C, T  = AES-GCM(k_msg, N, plaintext, aad=H)                          confidentiality + integrity
    E     = Enc(H, C, T);   sig = Sign(sender's key, E)                  who sent it
    mid   = SHA-256(Enc(E, sig))                                         message id

Relay checks: header, sender == session, signature, counter > last counter (replay).
Recipients check: signed state for epoch, sender active, signature, decrypt, counter.
"""
from dataclasses import dataclass

from app.core import encryption, signatures
from app.core.encoding import U64, U96, decode, enc, expect
from app.core.key_derivation import hkdf
from app.core.security import LABEL_MESSAGE, LABEL_MESSAGE_KEY, MAX_COUNTER, MAX_MESSAGE_BYTES
from app.models.group import EpochState
from app.utils.hashing import sha256
from app.utils.validators import ValidationError, require32


@dataclass
class MessageHeader:
    group_id: bytes
    epoch: int
    epoch_hash: bytes
    sender: bytes
    counter: int
    nonce: bytes
    header_bytes: bytes
    ciphertext: bytes
    tag: bytes


def message_key(state: EpochState, epoch_key: bytes, sender: bytes) -> bytes:
    return hkdf(epoch_key, state.epoch_salt,
                enc(LABEL_MESSAGE_KEY, state.group_id, U64(state.epoch), state.hash, sender))


def counter_nonce(counter: int) -> bytes:
    return counter.to_bytes(12, "big")


def build_envelope(state: EpochState, epoch_key: bytes, sender_private_key: bytes, sender: bytes,
                   counter: int, text: str) -> tuple[bytes, bytes]:
    """Encrypt-then-sign. Returns (envelope, signature)."""
    plaintext = text.encode("utf-8")
    if len(plaintext) > MAX_MESSAGE_BYTES:
        raise ValidationError("message too long")
    if counter >= MAX_COUNTER:
        raise ValidationError("counter exhausted: a new epoch is required")
    N = counter_nonce(counter)
    H = enc(LABEL_MESSAGE, state.group_id, U64(state.epoch), state.hash, sender, U96(counter), N)
    C, T = encryption.encrypt(message_key(state, epoch_key, sender), N, plaintext, H)
    E = enc(H, C, T)
    return E, signatures.sign(sender_private_key, E)


def message_id(envelope: bytes, signature: bytes) -> bytes:
    return sha256(enc(envelope, signature))


def parse_envelope(envelope: bytes) -> MessageHeader:
    """Decode without decrypting (the relay can do this; it has no key)."""
    if len(envelope) > MAX_MESSAGE_BYTES + 1024:
        raise ValidationError("envelope too large")
    H, C, T = expect(decode(envelope), [bytes, bytes, bytes])
    h = expect(decode(H), [str, bytes, U64, bytes, bytes, U96, bytes], LABEL_MESSAGE)
    hdr = MessageHeader(h[1], int(h[2]), require32(h[3]), require32(h[4]), int(h[5]), h[6], H, C, T)
    if hdr.nonce != counter_nonce(hdr.counter) or len(T) != 16:
        raise ValidationError("nonce does not match counter")
    return hdr


def open_envelope(state: EpochState, epoch_key: bytes, envelope: bytes, signature: bytes) -> tuple[MessageHeader, str]:
    """Recipient side: all end-to-end checks, then decrypt."""
    hdr = parse_envelope(envelope)
    if hdr.group_id != state.group_id or hdr.epoch != state.epoch or hdr.epoch_hash != state.hash:
        raise ValidationError("message is for another epoch")
    sender = state.active_member(hdr.sender)
    if sender is None:
        raise ValidationError("sender is not an active member of this epoch")
    if not signatures.verify(sender.public_key, envelope, signature):
        raise ValidationError("sender signature invalid")
    text = encryption.decrypt(message_key(state, epoch_key, hdr.sender), hdr.nonce, hdr.ciphertext,
                              hdr.tag, hdr.header_bytes)
    return hdr, text.decode("utf-8", errors="replace")
