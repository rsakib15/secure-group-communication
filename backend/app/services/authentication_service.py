"""Authentication service (design §2.5): challenge -> signed login -> session.

THE FIVE LOGIN CHECKS (acceptance predicate §2.5.2, direct-policy mode). A login is accepted
only if ALL pass:
    1. state          the login targets the current signed epoch (or the staged next one)
    2. credential     Alice's signature on the credential + exact match with the registry
    3. signature      the member's signature over the whole login context chi
    4. challenge      the challenge exists, is unused, not expired, and bound to this login
    5. policy         op and threshold t equal the signed policy AND issued level >= t

Sessions and challenges live only in memory. Administrator (Alice) logins use a
signed challenge with her pinned key.
"""

import time
from dataclasses import dataclass, field

from app.core import signatures
from app.core.encoding import EncodingError, enc
from app.core.security import (
    CHALLENGE_TTL_SECONDS,
    LABEL_ADMIN_LOGIN,
    new_token,
    random_bytes,
)
from app.models.credential import Credential, parse_credential
from app.models.login import LoginContext, parse_login
from app.models.membership import credential_matches
from app.services.errors import RelayError
from app.services.group_service import GroupService
from app.utils.validators import ValidationError


@dataclass
class Session:
    token: str
    account_id: bytes
    public_key: bytes
    epoch: int
    epoch_hash: bytes
    session_id: bytes
    op: str
    key_only: bool  # True while logged into the STAGED epoch (can receive K_e, cannot chat yet)
    login_record: dict  # signed login, forwarded to Alice so she can verify it herself
    created_at: float = field(default_factory=time.time)


@dataclass
class LoginReport:
    checks: list
    ctx: LoginContext | None = None
    credential: Credential | None = None
    key_only: bool = False

    @property
    def ok(self) -> bool:
        return bool(self.checks) and all(c["ok"] for c in self.checks)

    def add(self, name, ok, detail=""):
        self.checks.append({"check": name, "ok": bool(ok), "detail": detail})
        return ok


class AuthenticationService:
    def __init__(self, groups: GroupService):
        self.groups = groups
        self.cfg = groups.cfg
        self.challenges: dict[bytes, dict] = {}
        self.sessions: dict[str, Session] = {}
        self.admin_nonces: dict[bytes, float] = {}
        self.admin_tokens: dict[str, float] = {}

    # ------------------------------------------------------------------ challenge
    def issue_challenge(self, account_id: bytes, op: str, epoch: int) -> dict:
        now = time.monotonic()
        self.challenges = {
            k: v for k, v in self.challenges.items() if v["expires"] > now
        }
        if len(self.challenges) > 10_000:
            raise RelayError(429, "too-many-pending-challenges")
        state, _ = self.groups.target_for_login(epoch)
        if state is None:
            raise RelayError(409, "epoch-not-available")
        if op not in state.policy:
            raise RelayError(400, "unknown-operation")
        nu, sid = random_bytes(32), random_bytes(32)
        self.challenges[nu] = {
            "session_id": sid,
            "account_id": account_id,
            "op": op,
            "epoch": epoch,
            "expires": now + CHALLENGE_TTL_SECONDS,
            "used": False,
        }
        return {
            "challenge": nu.hex(),
            "session_id": sid.hex(),
            "epoch": state.epoch,
            "epoch_hash": state.hash.hex(),
            "threshold": state.policy[op],
        }

    # ------------------------------------------------------------------ the five checks
    def check_login(
        self, cred_body, cred_sig, login_body, login_sig, demo: bool
    ) -> LoginReport:
        r = LoginReport(checks=[])
        try:
            ctx = parse_login(login_body)
        except (EncodingError, ValidationError) as e:
            r.add("parse", False, str(e))
            return r
        r.ctx = ctx

        # 1. state
        state, key_only = self.groups.target_for_login(ctx.epoch, ctx.epoch_hash)
        if not r.add(
            "1 state",
            state is not None and ctx.group_id == self.cfg.group_id,
            "" if state else "stale or unknown epoch",
        ):
            return r
        r.key_only = key_only

        # 2. credential
        try:
            cred = parse_credential(
                self.cfg.group_id, self.cfg.admin_public_key, cred_body, cred_sig
            )
            ok = (
                credential_matches(cred, state.member(cred.account_id))
                and cred.account_id == ctx.account_id
                and cred.public_key == ctx.public_key
                and cred.digest == ctx.credential_digest
            )
            r.credential = cred
            r.add(
                "2 credential",
                ok,
                "" if ok else "not the current active credential for this account",
            )
        except (EncodingError, ValidationError) as e:
            r.add("2 credential", False, str(e))

        # 3. member signature over chi
        r.add("3 signature", signatures.verify(ctx.public_key, login_body, login_sig))

        # 4. challenge (fresh, unused, bound to this account/op/epoch/session)
        ch = self.challenges.get(ctx.challenge)
        ok = (
            ch is not None
            and not ch["used"]
            and ch["expires"] >= time.monotonic()
            and ch["session_id"] == ctx.session_id
            and ch["account_id"] == ctx.account_id
            and ch["op"] == ctx.op
            and ch["epoch"] == ctx.epoch
        )
        r.add("4 challenge", ok, "" if ok else "missing, used, expired or mismatched")

        # 5. direct policy: threshold from the signed policy, level from the Alice-signed credential
        threshold = state.policy.get(ctx.op)
        is_demo_op = ctx.op.startswith("policy-check")
        if threshold is None or threshold != ctx.threshold or is_demo_op != demo:
            r.add(
                "5 policy", False, "operation/threshold differ from the signed policy"
            )
        elif r.credential is None:
            r.add("5 policy", False, "no valid credential, so no trusted level")
        else:
            level = r.credential.level
            r.add(
                "5 policy",
                level >= threshold,
                f"issued level {level} {'>=' if level >= threshold else '<'} t = {threshold}",
            )
        return r

    def _consume(self, r: LoginReport):
        """Mark the challenge used — even if the login failed — so it can never be retried."""
        if r.ctx and r.ctx.challenge in self.challenges:
            self.challenges[r.ctx.challenge]["used"] = True

    def login(
        self, cred_body, cred_sig, login_body, login_sig, raw_record: dict
    ) -> tuple[Session, LoginReport]:
        r = self.check_login(cred_body, cred_sig, login_body, login_sig, demo=False)
        self._consume(r)
        if not r.ok:
            failed = next(
                (c for c in r.checks if not c["ok"]), {"check": "?", "detail": ""}
            )
            raise RelayError(
                403, f"login-rejected: {failed['check']} {failed['detail']}".strip()
            )
        ctx = r.ctx
        s = Session(
            new_token(),
            ctx.account_id,
            ctx.public_key,
            ctx.epoch,
            ctx.epoch_hash,
            ctx.session_id,
            ctx.op,
            r.key_only,
            raw_record,
        )
        self.sessions[s.token] = s
        return s, r

    def policy_check(self, cred_body, cred_sig, login_body, login_sig) -> LoginReport:
        """Demo endpoint: runs all checks for a t=2/3 operation, creates NO session."""
        r = self.check_login(cred_body, cred_sig, login_body, login_sig, demo=True)
        self._consume(r)
        return r

    # ------------------------------------------------------------------ sessions
    def session(self, token: str | None, allow_key_only: bool = False) -> Session:
        s = self.sessions.get(token or "")
        if s is None:
            raise RelayError(401, "session-invalid")
        if s.key_only and not allow_key_only:
            raise RelayError(403, "session-key-only (waiting for epoch activation)")
        return s

    def logout(self, token: str):
        self.sessions.pop(token, None)

    # ------------------------------------------------------------------ administrator
    def admin_challenge(self) -> bytes:
        n = random_bytes(32)
        self.admin_nonces[n] = time.monotonic() + 60
        return n

    def admin_login(self, nonce: bytes, signature: bytes) -> str:
        exp = self.admin_nonces.pop(nonce, None)
        if exp is None or exp < time.monotonic():
            raise RelayError(403, "admin-challenge-invalid")
        if not signatures.verify(
            self.cfg.admin_public_key,
            enc(LABEL_ADMIN_LOGIN, self.cfg.group_id, nonce),
            signature,
        ):
            raise RelayError(403, "admin-signature-invalid")
        token = new_token()
        self.admin_tokens[token] = time.monotonic() + 12 * 3600
        return token

    def require_admin(self, token: str | None):
        exp = self.admin_tokens.get(token or "")
        if exp is None or exp < time.monotonic():
            raise RelayError(401, "admin-session-invalid")
