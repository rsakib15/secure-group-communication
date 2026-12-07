"""ALICE (administrator). Runs on Alice's computer, never on the relay.

Alice is the only one who has:
    * the admin signing key skA       -> signs credentials, epoch states, key packages
    * every epoch key K_e             -> delivers it to members; can read messages (moderation)

Main operations:
    setup()            one time: Alice's keys + group.json
    connect()          log in to the relay; publish epoch 1 if the group is new
    approve()          issue credentials           -> new epoch
    revoke()           mark a member revoked        -> new epoch (fresh K_e the member never gets)
    change_level()     reissue a credential         -> new epoch
    reinstate()        let a revoked member back in -> new epoch
    serve_key_requests()  verify each member's signed login, then send K_e sealed to that login
"""

from __future__ import annotations

import os
import time

from app.core import signatures
from app.core.encoding import enc
from app.core.security import DEFAULT_POLICY, LABEL_ADMIN_LOGIN, ZERO32, random_bytes
from app.core.encryption import DecryptionError
from app.models.credential import issue_credential, parse_credential
from app.models.group import (
    EpochState,
    GroupConfig,
    activate_body,
    freeze_body,
    parse_state,
    sign_state,
)
from app.models.key_package import build_key_package
from app.models.login import parse_login
from app.models.membership import Membership, credential_matches
from app.models.message import open_envelope
from app.models.user import parse_registration
from app.utils.validators import ValidationError, b64d, b64e
from client.api_client import ApiClient
from client.crypto.key_storage import (
    Store,
    check_password_strength,
    hash_password,
    save_json,
    verify_password,
)
from client.crypto.message_crypto import decode_payload
from client.crypto.local_keys import new_admin_identity, new_epoch_secrets


class AdminError(Exception):
    pass


def setup(deploy_dir: str, admin_dir: str, admin_password: str) -> GroupConfig:
    check_password_strength(admin_password)
    private_key, public_key = new_admin_identity()
    cfg = GroupConfig(group_id=random_bytes(32), admin_public_key=public_key)
    os.makedirs(deploy_dir, exist_ok=True)
    save_json(os.path.join(deploy_dir, "group.json"), cfg.to_json())
    save_json(
        os.path.join(admin_dir, "admin_secret.json"),
        {
            "private_key": private_key.hex(),
            "next_serial": 1,
            "web_password": hash_password(admin_password),
            "epochs": {},
            "transition": None,
        },
    )
    return cfg


class AdminFlow:
    def __init__(self, deploy_dir: str, admin_dir: str, api: ApiClient):
        self.cfg = GroupConfig.load(deploy_dir)
        self.secret = Store(os.path.join(admin_dir, "admin_secret.json"))
        self.private_key = bytes.fromhex(self.secret["private_key"])
        if signatures.public_key_of(self.private_key) != self.cfg.admin_public_key:
            raise AdminError("admin_secret.json does not match group.json")
        self.api = api
        self.log: list[str] = []
        self.messages: list[dict] = []
        self.last_seq = 0
        self.keys_sent = 0

    def _log(self, text: str):
        self.log.append(time.strftime("%H:%M:%S  ") + text)

    def check_web_password(self, password: str) -> bool:
        return verify_password(password, self.secret["web_password"])

    def state(self, epoch: int) -> EpochState:
        e = self.secret["epochs"][str(epoch)]
        return parse_state(self.cfg, b64d(e["body"]), b64d(e["signature"]))

    def epoch_key(self, epoch: int) -> bytes:
        return bytes.fromhex(self.secret["epochs"][str(epoch)]["epoch_key"])

    @property
    def current_epoch(self) -> int:
        return max(
            (int(e) for e, v in self.secret["epochs"].items() if v["active"]), default=0
        )

    def current_state(self) -> EpochState | None:
        return self.state(self.current_epoch) if self.current_epoch else None

    def _sign(self, body: bytes) -> dict:
        return {
            "body": b64e(body),
            "signature": b64e(signatures.sign(self.private_key, body)),
        }

    def _new_epoch(self, epoch, prev_hash, members, policy) -> dict:
        epoch_key, salt = new_epoch_secrets()
        st = sign_state(
            self.private_key,
            EpochState(self.cfg.group_id, epoch, prev_hash, salt, policy, members),
        )
        return {
            "body": b64e(st.body),
            "signature": b64e(st.signature),
            "epoch_key": epoch_key.hex(),
            "active": False,
        }

    def connect(self):
        nonce = self.api.admin_challenge()
        sig = signatures.sign(
            self.private_key,
            enc(LABEL_ADMIN_LOGIN, self.cfg.group_id, bytes.fromhex(nonce)),
        )
        self.api.admin_login(nonce, b64e(sig))
        status = self.api.status()
        if status["active_epoch"] is None:
            if self.secret["epochs"]:
                self._log(
                    "relay has no group history: starting a fresh history from epoch 1"
                )
                self.secret["epochs"], self.secret["transition"] = {}, None
                self.secret.save()
            self.initialize_group()
        elif self.secret.get("transition"):
            self._resume(status)
        self._log(f"connected to relay; active epoch {self.current_epoch}")

    def initialize_group(self):
        if "1" not in self.secret["epochs"]:
            self.secret["epochs"]["1"] = self._new_epoch(
                1, ZERO32, {}, dict(DEFAULT_POLICY)
            )
            self.secret.save()
        e1 = self.secret["epochs"]["1"]
        self.api.publish_genesis({"body": e1["body"], "signature": e1["signature"]})
        e1["active"] = True
        self.secret.save()
        self._log("published genesis epoch 1")

    def transition(self, change, reason: str, credentials: list | None = None) -> int:
        if self.secret.get("transition"):
            raise AdminError("a transition is already in progress")
        cur = self.current_state()
        members, policy = dict(cur.members), dict(cur.policy)
        change(members, policy)
        new_epoch = cur.epoch + 1
        self.secret["epochs"][str(new_epoch)] = self._new_epoch(
            new_epoch, cur.hash, members, policy
        )
        self.secret["transition"] = {
            "id": random_bytes(32).hex(),
            "from": cur.epoch,
            "to": new_epoch,
            "reason": reason,
            "credentials": credentials or [],
        }
        self.secret.save()
        self._run(self.secret["transition"])
        return new_epoch

    def _run(self, j: dict):
        tid = bytes.fromhex(j["id"])
        old, new = self.state(j["from"]), self.state(j["to"])
        new_rec = self.secret["epochs"][str(j["to"])]
        self.api.freeze(
            self._sign(freeze_body(self.cfg.group_id, old.epoch, old.hash, tid))
        )  # step 1
        self.api.stage(
            j["id"],
            {"body": new_rec["body"], "signature": new_rec["signature"]},  # step 2
            j["credentials"],
        )
        self.serve_key_requests()
        self.api.activate(
            self._sign(activate_body(self.cfg.group_id, new.epoch, new.hash, tid))
        )  # step 3
        new_rec["active"] = True
        self.secret["transition"] = None
        self.secret.save()
        self._log(f"epoch {new.epoch} active ({j['reason']}) with a fresh K_e")

    def _resume(self, status):
        j = self.secret["transition"]
        self._log(f"resuming unfinished transition to epoch {j['to']}")
        if status["active_epoch"] == j["to"]:
            self.secret["epochs"][str(j["to"])]["active"] = True
            self.secret["transition"] = None
            self.secret.save()
        else:
            self._run(j)

    def pending_registrations(self) -> list[dict]:
        out = []
        for r in self.api.pending_registrations():
            try:
                req = parse_registration(
                    self.cfg.group_id, b64d(r["body"]), b64d(r["signature"])
                )
                out.append(
                    {
                        "account_id": req.account_id,
                        "public_key": req.public_key,
                        "handle": req.handle,
                        "note": req.note,
                        "fingerprint": signatures.fingerprint(req.public_key),
                    }
                )
            except ValidationError as e:
                self._log(f"ignored invalid registration: {e}")
        return out

    def _next_serial(self) -> int:
        s = self.secret["next_serial"]
        self.secret["next_serial"] = s + 1
        return s

    def approve(self, decisions: list[tuple[bytes, int]]) -> int:
        pending = {r["account_id"]: r for r in self.pending_registrations()}
        cur = self.current_state()
        creds = []
        for account_id, level in decisions:
            r = pending.get(account_id)
            if r is None:
                raise AdminError("registration is not pending")
            if any(m.handle == r["handle"] for m in cur.members.values()):
                raise AdminError(f"handle '{r['handle']}' is already used")
            creds.append(
                issue_credential(
                    self.private_key,
                    self.cfg.group_id,
                    account_id,
                    r["public_key"],
                    level,
                    self._next_serial(),
                    r["handle"],
                )
            )
        self.secret.save()

        def change(members, _policy):
            for c in creds:
                members[c.account_id] = Membership.from_credential(c)

        names = ", ".join(f"{c.handle} (level {c.level})" for c in creds)
        return self.transition(
            change,
            f"admitted {names}",
            [{"body": b64e(c.body), "signature": b64e(c.signature)} for c in creds],
        )

    def reject(self, account_id: bytes):
        self.api.reject_registration(account_id.hex())
        self._log(f"rejected registration {account_id.hex()[:8]}")

    def revoke(self, account_id: bytes) -> int:
        m = self.current_state().active_member(account_id)
        if m is None:
            raise AdminError("not an active member")

        def change(members, _policy):
            members[account_id] = m.revoked()

        return self.transition(change, f"revoked {m.handle}")

    def reinstate(self, account_id: bytes, level: int | None = None) -> int:
        m = self.current_state().member(account_id)
        if m is None or m.is_active:
            raise AdminError("only a revoked member can be reinstated")
        level = level or m.level
        c = issue_credential(
            self.private_key,
            self.cfg.group_id,
            account_id,
            m.public_key,
            level,
            self._next_serial(),
            m.handle,
        )
        self.secret.save()

        def change(members, _policy):
            members[account_id] = Membership.from_credential(c)  # status "active" again

        return self.transition(
            change,
            f"reinstated {m.handle} (level {level})",
            [{"body": b64e(c.body), "signature": b64e(c.signature)}],
        )

    def change_level(self, account_id: bytes, level: int) -> int:
        m = self.current_state().active_member(account_id)
        if m is None:
            raise AdminError("not an active member")
        c = issue_credential(
            self.private_key,
            self.cfg.group_id,
            account_id,
            m.public_key,
            level,
            self._next_serial(),
            m.handle,
        )
        self.secret.save()

        def change(members, _policy):
            members[account_id] = Membership.from_credential(c)

        return self.transition(
            change,
            f"{m.handle}: level {m.level} -> {level}",
            [{"body": b64e(c.body), "signature": b64e(c.signature)}],
        )

    def rotate_key(self) -> int:
        return self.transition(lambda members, policy: None, "manual key rotation")

    def serve_key_requests(self) -> int:
        sent = 0
        for req in self.api.key_requests():
            try:
                packages, epochs = self._package_for(
                    req["login"], req.get("missing_epochs", [])
                )
                self.api.upload_key_packages(
                    req["request_id"],
                    [
                        {"envelope": b64e(e), "signature": b64e(sg)}
                        for e, sg in packages
                    ],
                )
                sent += 1
                self.keys_sent += 1
                who = self._handle(bytes.fromhex(req["account_id"]), req["epoch"])
                extra = f" + missed epochs {epochs[1:]}" if len(epochs) > 1 else ""
                self._log(f"sent K_{req['epoch']} to {who}{extra}")
            except (AdminError, ValidationError, ValueError) as e:
                self._log(f"refused key request: {e}")
        return sent

    def _package_for(self, login: dict, missing_epochs: list[int]):
        """Alice does NOT trust the relay's decision: she re-checks the signed login herself.
        Returns ([(envelope, signature), ...], [epochs]): the login's epoch key first, then
        CATCH-UP keys for earlier epochs the member missed while logged out — but only epochs in
        which HER signed registry lists this member (same key) as active. Epochs where the member
        was revoked, or before it joined, are never delivered."""
        body, sig = b64d(login["login_body"]), b64d(login["login_signature"])
        ctx = parse_login(body)
        if str(ctx.epoch) not in self.secret["epochs"]:
            raise AdminError("unknown epoch")
        st = self.state(ctx.epoch)
        if ctx.epoch_hash != st.hash or ctx.group_id != self.cfg.group_id:
            raise AdminError("login is not for a state I signed")
        cred = parse_credential(
            self.cfg.group_id,
            self.cfg.admin_public_key,
            b64d(login["credential_body"]),
            b64d(login["credential_signature"]),
        )
        if (
            not credential_matches(cred, st.member(ctx.account_id))
            or cred.digest != ctx.credential_digest
        ):
            raise AdminError("credential is not current (revoked or replaced)")
        if not signatures.verify(ctx.public_key, body, sig):
            raise AdminError("member's login signature is invalid")
        if st.policy.get(ctx.op) != ctx.threshold or cred.level < ctx.threshold:
            raise AdminError("access policy not satisfied (issued level < t)")
        if not self.secret.get("transition") and ctx.epoch < self.current_epoch:
            raise AdminError("login for an old epoch")
        packages = [
            build_key_package(
                self.cfg, self.private_key, ctx, st, self.epoch_key(ctx.epoch)
            )
        ]
        epochs = [ctx.epoch]
        for e in sorted(set(int(x) for x in missing_epochs)):
            if not (0 < e < ctx.epoch) or str(e) not in self.secret["epochs"]:
                continue
            old = self.state(e)
            entry = old.active_member(ctx.account_id)
            if entry is not None and entry.public_key == ctx.public_key:
                packages.append(
                    build_key_package(
                        self.cfg, self.private_key, ctx, old, self.epoch_key(e)
                    )
                )
                epochs.append(e)
        return packages, epochs

    def deliveries(self) -> list[dict]:
        return self.api.key_deliveries()

    def read_messages(self) -> list[dict]:
        new = []
        for m in self.api.admin_messages(self.last_seq):
            self.last_seq = m["seq"]
            item = {"seq": m["seq"], "epoch": m["epoch"], "time": m["created_at"]}
            try:
                st = self.state(m["epoch"])
                hdr, plain = open_envelope(
                    st,
                    self.epoch_key(m["epoch"]),
                    b64d(m["envelope"]),
                    b64d(m["signature"]),
                )
                who = st.members[hdr.sender]
                payload = decode_payload(plain)
                if payload["type"] == "presence":
                    verb = (
                        "logged in"
                        if payload["event"] == "online"
                        else (
                            "was logged out after 5 minutes idle"
                            if payload.get("reason") == "idle"
                            else "logged out"
                        )
                    )
                    item.update(
                        sender=hdr.sender,
                        handle=who.handle,
                        level=who.level,
                        kind="presence",
                        text=f"{who.handle} {verb}",
                        verified=True,
                    )
                else:
                    item.update(
                        sender=hdr.sender,
                        handle=who.handle,
                        level=who.level,
                        kind="msg",
                        text=str(payload.get("text", "")),
                        verified=True,
                    )
            except (ValidationError, DecryptionError, KeyError) as e:
                item.update(
                    sender=None,
                    handle="?",
                    text=f"[cannot verify: {e}]",
                    verified=False,
                )
            new.append(item)
        self.messages.extend(new)
        return new

    def _handle(self, account_id: bytes, epoch: int) -> str:
        try:
            return self.state(epoch).members[account_id].handle
        except KeyError:
            return account_id.hex()[:8]

    def members(self) -> list[Membership]:
        st = self.current_state()
        return (
            sorted(st.members.values(), key=lambda m: (not m.is_active, m.handle))
            if st
            else []
        )
