"""Epoch-key package (design §2.8): how Alice gives K_e to ONE member through the relay.

Alice (after re-checking the member's signed login):
    a, A    = fresh X25519 key pair
    Z       = DH(a, X)                    X came from the member's signed login
    k_wrap  = HKDF(Z, salt, Enc("wrap", chi, A, X, salt))
    P       = Enc("epoch-secret", G, e, h_e, K_e, s_e)
    C, T    = AES-GCM(k_wrap, nonce=0, P, aad=J)     J = key context (chi, A, X, salt, nonce)
    E       = Enc(J, C, T);   sig = Sign(Alice, E)

Member:  verify sig -> check J has HER chi -> Z = DH(x, A) -> same k_wrap -> decrypt -> K_e.
Catch-up: the same delivery may carry extra packages (each with its own fresh A and salt) for
earlier epochs the member missed while logged out — only epochs where the member was active.
The relay sees E but has neither a nor x, so it cannot compute Z or K_e.
A zero nonce is safe because k_wrap is brand-new and used exactly once.
"""
from app.core import encryption, key_exchange, signatures
from app.core.encoding import U64, decode, enc, expect
from app.core.key_derivation import hkdf
from app.core.security import LABEL_EPOCH_SECRET, LABEL_KEY_ACK, LABEL_KEY_CONTEXT, LABEL_WRAP, random_bytes
from app.models.group import EpochState, GroupConfig
from app.models.login import LoginContext
from app.utils.hashing import sha256
from app.utils.validators import ValidationError, require32

ZERO_NONCE = bytes(12)


def _wrap_key(shared: bytes, ctx: LoginContext, A: bytes, X: bytes, salt: bytes) -> bytes:
    return hkdf(shared, salt, enc(LABEL_WRAP, ctx.chi(), A, X, salt))


def build_key_package(cfg: GroupConfig, admin_private_key: bytes, ctx: LoginContext,
                      state: EpochState, epoch_key: bytes) -> tuple[bytes, bytes]:
    """Alice only. Returns (envelope, signature)."""
    a, A = key_exchange.generate_keypair()
    salt = random_bytes(32)
    k_wrap = _wrap_key(key_exchange.shared_secret(a, ctx.dh_public), ctx, A, ctx.dh_public, salt)
    J = enc(LABEL_KEY_CONTEXT, ctx.chi(), A, ctx.dh_public, salt, ZERO_NONCE)
    P = enc(LABEL_EPOCH_SECRET, cfg.group_id, U64(state.epoch), state.hash, epoch_key, state.epoch_salt)
    C, T = encryption.encrypt(k_wrap, ZERO_NONCE, P, J)
    E = enc(J, C, T)
    return E, signatures.sign(admin_private_key, E)


def open_key_package(cfg: GroupConfig, ctx: LoginContext, my_dh_private: bytes, state_of,
                     envelope: bytes, signature: bytes) -> tuple[int, bytes]:
    """Member only. Returns (epoch, K_epoch) after every check passes.

    `state_of(epoch)` returns the member's own VERIFIED signed state for that epoch. A delivery
    normally holds the key of the login's epoch, plus the keys of earlier epochs the member
    missed while logged out (only epochs in which Alice's signed registry lists the member as
    active). Every package is bound to this login (chi, X) and checked against its signed state."""
    if not signatures.verify(cfg.admin_public_key, envelope, signature):
        raise ValidationError("key package not signed by the administrator")
    J, C, T = expect(decode(envelope), [bytes, bytes, bytes])
    j = expect(decode(J), [str, tuple, bytes, bytes, bytes, bytes], LABEL_KEY_CONTEXT)
    if j[1] != ctx.chi() or j[3] != ctx.dh_public or j[5] != ZERO_NONCE:
        raise ValidationError("key package belongs to a different login")
    A, salt = require32(j[2]), j[4]
    k_wrap = _wrap_key(key_exchange.shared_secret(my_dh_private, A), ctx, A, ctx.dh_public, salt)
    P = encryption.decrypt(k_wrap, ZERO_NONCE, C, T, J)
    p = expect(decode(P), [str, bytes, U64, bytes, bytes, bytes], LABEL_EPOCH_SECRET)
    epoch = int(p[2])
    if epoch > ctx.epoch:
        raise ValidationError("key package for a future epoch")
    state = state_of(epoch)
    if state is None or p[1] != cfg.group_id or p[3] != state.hash or p[5] != state.epoch_salt:
        raise ValidationError("epoch secret does not match the signed epoch state")
    return epoch, require32(p[4])


def key_ack_body(group_id, epoch, account_id, session_id, envelope) -> bytes:
    """Member signs this after installing K_e (delivery receipt)."""
    return enc(LABEL_KEY_ACK, group_id, U64(epoch), account_id, session_id, sha256(envelope))
