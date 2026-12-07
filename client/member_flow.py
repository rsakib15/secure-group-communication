"""A MEMBER (Bob, Carl, ...). Runs on the member's own computer.

The login state machine (design eq. 2.9):

    Disconnected -> Challenged -> Authenticated -> KeyReady -> ChatReady
                    got a fresh   relay accepted  K_e received  epoch is active,
                    challenge     the 5 checks    and verified  may send messages

tick() is called every second or so (and immediately on WebSocket events). It:
    1. checks registration status (until approved)
    2. downloads and VERIFIES the signed epoch-state chain
    3. logs in again whenever a new epoch appears (or the session was closed)
    4. picks up the epoch-key package
    5. announces "logged in" once per sign-in, sends the outbox, fetches + decrypts messages

The profile file is encrypted with the user's password (client/crypto/key_storage.py),
so a MemberFlow only exists while the user is logged in. sign_out() announces
"logged out", closes the relay session and the agent then locks the profile.
"""
from __future__ import annotations

import os
import random
import time

from app.core import key_exchange, signatures
from app.core.encoding import U64, U96, decode, enc
from app.core.security import ACTIVE, LABEL_MESSAGE, OP_CHAT, REVOKED, ZERO32
from app.models.credential import Credential, credential_body, parse_credential
from app.models.group import EpochState, GroupConfig, parse_activate, parse_state
from app.models.key_package import key_ack_body, open_key_package
from app.models.login import LoginContext
from app.models.message import counter_nonce
from app.models.user import RegistrationRequest
from app.utils.validators import b64d, b64e
from client.api_client import ApiClient, ApiError
from client.crypto.key_storage import Store, location_exists
from client.crypto.local_keys import new_member_identity
from client.crypto.message_crypto import (MessageRejected, decrypt_message, encrypt_message, presence_payload,
                                           reserve_counter, text_payload)

DISCONNECTED, CHALLENGED, AUTHENTICATED, KEY_READY, CHAT_READY = (
    "Disconnected", "Challenged", "Authenticated", "KeyReady", "ChatReady")
PHASES = [DISCONNECTED, CHALLENGED, AUTHENTICATED, KEY_READY, CHAT_READY]


class MemberError(Exception):
    pass


class StateConflict(MemberError):
    """Two different signed states for the same epoch: stop and alert (design §2.4.1)."""


def create_profile(path, deploy_dir: str, relay_url: str, handle: str, password: str) -> None:
    """SIGN-UP: new pseudonymous identity, encrypted with the user's password.
    group.json is copied in (= Alice's key is pinned)."""
    if location_exists(path):
        raise MemberError("that username is already taken")
    cfg = GroupConfig.load(deploy_dir)
    identity = new_member_identity()
    public = {"handle": handle, "account_id": identity["account_id"], "public_key": identity["public_key"]}
    Store.create_protected(path, public, {
        **identity, "handle": handle, "relay_url": relay_url,
        "deploy_dir": os.path.abspath(deploy_dir), "group": cfg.to_json(),
        "status": "new", "credential": None,
        "states": {}, "highest": None, "active_epoch": None,   # verified signed-state chain
        "epoch_keys": {},             # epoch -> K_e (hex)
        "counters": {},               # epoch -> next send counter
        "seen_counters": {},          # "epoch:sender" -> last counter accepted from that sender
        "last_seq": 0, "history": [], "outbox": [],
        "log": [],                    # activity log shown to the user
    }, password)


class MemberFlow:
    def __init__(self, profile_path, password: str, api: ApiClient | None = None, auto_reconnect: bool = True):
        """LOGIN: opens the password-encrypted profile (wrong password -> VaultError).

        auto_reconnect=True   after a key change (new epoch) or a lost session, log in again by itself.
        auto_reconnect=False  (AUTO_RECONNECT=false) stop and wait for the member to click Reconnect.
        The first login after signing in is always automatic, and so is a retry after a failed
        challenge (e.g. the epoch was switching at that moment)."""
        self.store = Store.open_protected(profile_path, password)
        self.cfg = GroupConfig.from_json(self.store["group"])
        self.private_key = bytes.fromhex(self.store["private_key"])
        self.public_key = bytes.fromhex(self.store["public_key"])
        self.account_id = bytes.fromhex(self.store["account_id"])
        self.api = api or ApiClient(self.store["relay_url"])
        # in-memory session state (gone when the app closes)
        self.phase = DISCONNECTED
        self.session_epoch: int | None = None
        self.ctx: LoginContext | None = None
        self._dh_private: bytes | None = None
        self.last_login: dict = {}
        self.announce_online = False       # set at sign-in: send "logged in" once chat-ready
        self.auto_reconnect = auto_reconnect
        self._may_login = True             # first login of this sign-in, or a Reconnect click
        self.reconnect_needed: dict | None = None   # manual mode: why the member must click Reconnect

    # ------------------------------------------------------------------ helpers
    @property
    def handle(self) -> str:
        return self.store["handle"]

    @property
    def fingerprint(self) -> str:
        return signatures.fingerprint(self.public_key)

    @property
    def events(self) -> list[str]:
        return self.store["log"]

    def _event(self, text: str):
        log = self.store["log"]
        if log and log[-1][21:] == text:      # don't repeat the same line every second
            return
        log.append(time.strftime("%Y-%m-%d %H:%M:%S  ") + text)
        del log[:-500]
        self.store.save()

    def state(self, epoch: int) -> EpochState:
        s = self.store["states"][str(epoch)]
        return parse_state(self.cfg, b64d(s["body"]), b64d(s["signature"]))

    def credential(self) -> Credential | None:
        c = self.store["credential"]
        return parse_credential(self.cfg.group_id, self.cfg.admin_public_key, b64d(c["body"]),
                                b64d(c["signature"])) if c else None

    def has_key(self, epoch) -> bool:
        return str(epoch) in self.store["epoch_keys"]

    def epoch_key(self, epoch) -> bytes:
        return bytes.fromhex(self.store["epoch_keys"][str(epoch)])

    # ------------------------------------------------------------------ 1. registration
    def register(self, note: str = ""):
        challenge = bytes.fromhex(self.api.registration_challenge())
        req = RegistrationRequest(self.cfg.group_id, self.account_id, self.public_key, self.handle, note, challenge)
        body = req.body()
        self.api.register(b64e(body), b64e(signatures.sign(self.private_key, body)))
        self.store["status"] = "pending"
        self.store.save()
        self._event("registration sent — waiting for Alice to approve")

    def check_registration(self) -> str:
        status = self.api.registration_status(self.account_id.hex())
        if status == "approved" and self.store["status"] != "approved":
            self._event("Alice approved your registration")
        if status in ("approved", "rejected", "revoked"):
            self.store["status"] = status
            self.store.save()
        return status

    def fetch_credential(self) -> Credential:
        c = self.api.credential(self.account_id.hex())
        cred = parse_credential(self.cfg.group_id, self.cfg.admin_public_key, b64d(c["body"]), b64d(c["signature"]))
        if cred.account_id != self.account_id or cred.public_key != self.public_key:
            raise MemberError("credential is not for my key")
        self.store["credential"] = c
        self.store.save()
        return cred

    # ------------------------------------------------------------------ 2. verify the signed state chain
    def sync_state(self) -> dict:
        hi = self.store["highest"]
        data = self.api.state_chain(hi["epoch"] if hi else 0)
        for s in data["states"]:
            st = parse_state(self.cfg, b64d(s["body"]), b64d(s["signature"]))   # Alice's signature
            hi = self.store["highest"]
            if hi is None:
                if st.epoch != 1 or st.prev_hash != ZERO32:
                    raise StateConflict("chain must start at epoch 1")
            elif st.epoch <= hi["epoch"]:
                if self.store["states"].get(str(st.epoch), {}).get("body") != s["body"]:
                    raise StateConflict(f"two different signed states for epoch {st.epoch}")
                continue
            elif st.epoch != hi["epoch"] + 1 or st.prev_hash.hex() != hi["hash"]:
                raise StateConflict("epoch chain broken (missing epoch or wrong previous hash)")
            self.store["states"][str(st.epoch)] = {"body": s["body"], "signature": s["signature"]}
            self.store["highest"] = {"epoch": st.epoch, "hash": st.hash.hex()}
        active = self.store["active_epoch"] or (1 if self.store["highest"] else None)
        for a in data["activations"]:
            act = parse_activate(self.cfg, b64d(a["body"]), b64d(a["signature"]))
            if str(act["epoch"]) in self.store["states"] and self.state(act["epoch"]).hash == act["hash"]:
                active = max(active or 0, act["epoch"])
        self.store["active_epoch"] = active
        self.store.save()
        staged = data["staged_epoch"] if data["staged_epoch"] and str(data["staged_epoch"]) in self.store["states"] else None
        return {"active": active, "staged": staged}

    # ------------------------------------------------------------------ 3. login
    def _login_request(self, state: EpochState, op: str, forge_level: int | None = None):
        """Build the signed login (direct-policy: no proof; the relay checks the credential's level).
        `forge_level` is a DEMO hook: send the credential with its level edited (Alice's signature breaks)."""
        cred = self.credential()
        ch = self.api.login_challenge(self.account_id.hex(), op, state.epoch)
        t = state.policy[op]
        if (ch["threshold"], ch["epoch_hash"]) != (t, state.hash.hex()):
            raise MemberError("relay's challenge disagrees with the signed policy")
        dh_private, dh_public = key_exchange.generate_keypair()
        ctx = LoginContext(self.cfg.group_id, state.epoch, state.hash, self.account_id, self.public_key,
                           cred.digest, op, t, bytes.fromhex(ch["challenge"]),
                           bytes.fromhex(ch["session_id"]), dh_public)
        body = ctx.body()
        cred_body = self.store["credential"]["body"]
        if forge_level is not None:
            cred_body = b64e(credential_body(cred.group_id, cred.account_id, cred.public_key, forge_level,
                                             cred.serial, cred.handle))
        req = {"credential_body": cred_body, "credential_signature": self.store["credential"]["signature"],
               "login_body": b64e(body), "login_signature": b64e(signatures.sign(self.private_key, body))}
        info = {"op": op, "threshold": t, "level": cred.level}
        return ctx, dh_private, req, info

    def connect(self):
        """Log in to the newest epoch (staged first, so keys arrive before activation)."""
        info = self.sync_state()
        epoch = info["staged"] or info["active"]
        state = self.state(epoch)
        me = state.member(self.account_id)
        if me is None:
            raise MemberError("not in the member list yet")
        if me.status == REVOKED:
            self.store["status"] = "revoked"
            self.store.save()
            raise MemberError("membership revoked")
        cred = self.credential()
        if cred is None or cred.digest != me.credential_digest:
            cred = self.fetch_credential()
            if cred.digest != me.credential_digest:
                raise MemberError("new credential not published yet")
        self._close_session()
        self.phase = CHALLENGED
        try:
            ctx, dh_private, req, info = self._login_request(state, OP_CHAT)
            resp = self.api.login(req)
        except Exception:
            # e.g. the challenge was refused because the epoch was switching right now:
            # go back to Disconnected so the next tick starts a fresh login
            self.phase = DISCONNECTED
            raise
        self.api.token, self.session_epoch, self.ctx, self._dh_private = resp["token"], ctx.epoch, ctx, dh_private
        self.phase = AUTHENTICATED
        self._may_login, self.reconnect_needed = False, None
        self.last_login = {**info, "checks": resp["checks"], "epoch": ctx.epoch, "time": time.time()}
        self._event(f"logged in to epoch {ctx.epoch} ({len(resp['checks'])} checks passed, "
                    f"level {info['level']} >= t = {info['threshold']})")
        if self.has_key(ctx.epoch):
            self.phase = KEY_READY      # same epoch: keep K_e and the counter
        else:
            self.api.request_key(self.missing_epochs(ctx.epoch))
        self._maybe_chat_ready()

    def _close_session(self):
        if self.api.token:
            try:
                self.api.logout()
            except ApiError:
                pass
        self.api.token = None
        self.phase, self.session_epoch, self.ctx, self._dh_private = DISCONNECTED, None, None, None

    def _maybe_chat_ready(self):
        if self.phase == KEY_READY and self.session_epoch == self.store["active_epoch"]:
            self.phase = CHAT_READY
            self._event(f"ready to chat in epoch {self.session_epoch}")

    # ------------------------------------------------------------------ 4. receive K_e
    def missing_epochs(self, current: int) -> list[int]:
        """Earlier epochs in which I was an active member but have no key (I was logged out)."""
        out = []
        for e in sorted(int(x) for x in self.store["states"]):
            if e < current and not self.has_key(e):
                entry = self.state(e).active_member(self.account_id)
                if entry is not None and entry.public_key == self.public_key:
                    out.append(e)
        return out

    def receive_key(self) -> bool:
        packages = self.api.key_packages()
        if not packages:
            return False

        def state_of(epoch):
            return self.state(epoch) if str(epoch) in self.store["states"] else None
        received = []
        for pkg in packages:
            epoch, key = open_key_package(self.cfg, self.ctx, self._dh_private, state_of,
                                          b64d(pkg["envelope"]), b64d(pkg["signature"]))
            self.store["epoch_keys"][str(epoch)] = key.hex()
            received.append(epoch)
        if self.session_epoch not in received:
            raise MemberError("delivery did not contain the current epoch key")
        self.store.save()
        self._dh_private = None   # one-time DH secret erased
        first = b64d(packages[0]["envelope"])
        ack = key_ack_body(self.cfg.group_id, self.session_epoch, self.account_id, self.ctx.session_id, first)
        self.api.acknowledge_key(b64e(ack), b64e(signatures.sign(self.private_key, ack)))
        self.phase = KEY_READY
        catch_up = sorted(e for e in received if e != self.session_epoch)
        self._event(f"received and verified the group key for epoch {self.session_epoch}"
                    + (f" (+ keys for epochs {catch_up} that you missed while logged out)" if catch_up else ""))
        self._maybe_chat_ready()
        return True

    # ------------------------------------------------------------------ the periodic driver
    def tick(self) -> list[dict]:
        if self.store["status"] in ("new", "rejected"):
            return []
        if self.store["status"] == "revoked":
            # keep watching the signed state: Alice may reinstate this member later
            info = self.sync_state()
            me = self.state(info["staged"] or info["active"]).member(self.account_id)
            if me is None or not me.is_active:
                return []
            self.store["status"] = "approved"
            self.store.save()
            self._event("Alice reinstated you: " + ("logging in to the new epoch" if self.auto_reconnect
                                                     else "click Reconnect to log in to the new epoch"))
        if self.store["status"] != "approved" and self.check_registration() != "approved":
            return []
        info = self.sync_state()
        target = info["staged"] or info["active"]
        me = self.state(target).member(self.account_id)
        if me is None:
            return []
        if me.status == REVOKED:
            if self.store["status"] != "revoked":
                self.store["status"] = "revoked"
                self.store.save()
                self._event("you were removed from the group by the administrator")
            self._close_session()
            return []
        try:
            if self.phase == DISCONNECTED or self.session_epoch is None or self.session_epoch < target:
                if self.auto_reconnect or self._may_login:
                    self.connect()
                else:
                    self._ask_for_reconnect(target)
                    if self.phase != CHAT_READY:      # old session already closed by the relay
                        return []
            if self.phase == AUTHENTICATED:
                self.receive_key()
            self._maybe_chat_ready()
            if self.phase == CHAT_READY:
                if self.announce_online:
                    self.announce_online = False
                    self.send_presence("online", "login")
                self.flush_outbox()
                return self.fetch_messages()
        except ApiError as e:
            if e.status == 401:      # relay closed our session (new epoch or restart)
                self._event("session ended (new epoch or relay restart) — " +
                            ("logging in again" if self.auto_reconnect else "click Reconnect to log in again"))
                self.api.token = None
                self.phase = DISCONNECTED
            else:
                self._event(f"relay said: {e.detail} (will retry)")
        except MemberError as e:
            self._event(f"login not possible yet: {e} (will retry)")
        return []

    def _ask_for_reconnect(self, target: int):
        """Manual mode: record (once) that a new login is needed; the page shows a banner."""
        if self.session_epoch is not None and self.session_epoch < target:
            why = {"reason": "key_rotated", "from_epoch": self.session_epoch, "to_epoch": target,
                   "text": f"The group key changed (epoch {self.session_epoch} → {target}). "
                           "Click Reconnect to log in again and get the new key."}
        else:
            why = {"reason": "session_ended", "from_epoch": self.session_epoch, "to_epoch": target,
                   "text": "Your session with the relay ended. Click Reconnect to log in again."}
        if self.reconnect_needed != why:
            self.reconnect_needed = why
            self._event("waiting for you to click Reconnect: " + why["text"].split(". ")[0].lower())

    # ------------------------------------------------------------------ presence + sign-out
    def send_presence(self, event: str, reason: str) -> dict:
        """'bob logged in / logged out' — a signed, encrypted group message like any other."""
        result = self._send_payload(presence_payload(event, reason))
        if result.get("ok"):
            self._event(f"told the group you are {'online' if event == 'online' else 'offline'} ({reason})")
        return result

    def sign_out(self, reason: str = "logout"):
        """LOGOUT (button or 5 minutes idle): announce it, then close the relay session.
        The agent then forgets the decrypted profile; the next login starts with a fresh challenge."""
        if self.phase == CHAT_READY:
            try:
                self.send_presence("offline", reason)
            except (ApiError, MemberError):
                pass
        self._event("signed out after 5 minutes without activity" if reason == "idle" else "signed out")
        self._close_session()

    def online_members(self) -> dict:
        """sender id -> {online, since}, from the latest presence notice of each member.
        I count as online myself while I'm signed in."""
        out: dict[str, dict] = {}
        for h in self.store["history"]:
            if h.get("kind") == "presence":
                out[h["sender"]] = {"online": h["event"] == "online", "since": h["time"]}
        out[self.account_id.hex()] = {"online": True, "since": time.time()}
        return out

    # ------------------------------------------------------------------ 5. messaging
    def send(self, text: str) -> dict:
        return self._send_payload(text_payload(text))

    def _send_payload(self, payload: str) -> dict:
        if self.phase != CHAT_READY:
            raise MemberError("not ready to chat (a new epoch is being set up)")
        epoch = self.session_epoch
        counter = reserve_counter(self.store, epoch)           # saved BEFORE encryption
        envelope, sig = encrypt_message(self.state(epoch), self.epoch_key(epoch), self.private_key,
                                        self.account_id, counter, payload)
        item = {"epoch": epoch, "envelope": b64e(envelope), "signature": b64e(sig), "counter": counter}
        self.store["outbox"].append(item)                       # saved BEFORE sending
        self.store.save()
        return self._send_item(item)

    def _send_item(self, item) -> dict:
        try:
            result = self.api.send_message(item["envelope"], item["signature"])
        except ApiError as e:
            if e.status in (401,) or e.detail == "epoch-frozen-or-stale":
                return {"ok": False, "detail": e.detail}        # keep in outbox, retry later
            self._remove_from_outbox(item)
            return {"ok": False, "detail": e.detail}
        self._remove_from_outbox(item)
        return {"ok": True, **result}

    def _remove_from_outbox(self, item):
        self.store["outbox"] = [o for o in self.store["outbox"] if o["envelope"] != item["envelope"]]
        self.store.save()

    def flush_outbox(self):
        for item in list(self.store["outbox"]):
            if item["epoch"] != self.session_epoch:   # encrypted for an old epoch: never re-encrypt, drop it
                self._remove_from_outbox(item)
                self._event("an unsent message from the previous epoch was dropped")
            else:
                self._send_item(item)                  # exact same bytes as before

    def fetch_messages(self) -> list[dict]:
        new = []
        for m in self.api.messages(self.store["last_seq"]):
            self.store["last_seq"] = m["seq"]
            base = {"seq": m["seq"], "epoch": m["epoch"], "time": m["created_at"]}
            e = m["epoch"]
            if not self.has_key(e) or str(e) not in self.store["states"]:
                new.append({**base, "kind": "nokey",
                            "text": f"(encrypted message from epoch {e} — you were not a member then, so you have no key)"})
                continue
            try:
                msg, is_new = decrypt_message(self.state(e), self.epoch_key(e), b64d(m["envelope"]),
                                              b64d(m["signature"]), self.store["seen_counters"])
            except MessageRejected as ex:
                new.append({**base, "kind": "error", "text": f"(rejected message: {ex})"})
                continue
            if is_new:
                if msg["kind"] == "msg" and msg["sender"] == self.account_id.hex():
                    msg["kind"] = "own"
                new.append({**base, **msg})
        self.store["history"].extend(new)
        self.store.save()
        return new

    # ------------------------------------------------------------------ manual re-login
    def relogin(self) -> dict:
        """'Reconnect' button: close the session and run the whole login from the start
        (fresh challenge, fresh signature, all five checks). Nothing is skipped, so it can
        never let in someone who would not pass the normal login."""
        status = self.store["status"]
        if status == "revoked":
            raise MemberError("you were removed by Alice; logging in is not possible until she reinstates you")
        if status != "approved" and self.check_registration() != "approved":
            raise MemberError("Alice has not approved your registration yet")
        self._close_session()
        self._event("manual re-login requested")
        self._may_login = True        # if this attempt fails (epoch switching), tick() retries it
        self.connect()
        if self.phase == AUTHENTICATED:
            self.receive_key()        # usually Alice's agent needs a moment; tick() finishes it
        return {"phase": self.phase, "epoch": self.session_epoch, "login": self.last_login}

    # ------------------------------------------------------------------ demos for the presentation
    def policy_demo(self, threshold: int) -> dict:
        """Access-policy check for t = 2 or 3 (direct-policy): the relay runs all five checks."""
        state = self.state(self.sync_state()["active"])
        _ctx, _dh, req, info = self._login_request(state, f"policy-check-{threshold}")
        return {"client": info, "relay": self.api.policy_check(req)}

    def attack(self, kind: str) -> str:
        """Send a malicious request; the relay must refuse it."""
        if self.phase != CHAT_READY:
            raise MemberError("log in first")
        epoch = self.session_epoch
        state = self.state(epoch)
        try:
            if kind == "tamper":
                counter = reserve_counter(self.store, epoch)
                envelope, sig = encrypt_message(state, self.epoch_key(epoch), self.private_key, self.account_id,
                                                counter, "original")
                H, C, T = decode(envelope)
                bad = enc(H, bytes([C[0] ^ 1]) + C[1:], T)            # change one ciphertext bit
                self.api.send_message(b64e(bad), b64e(sig))
            elif kind == "impersonate":
                victims = [m for m in state.members.values() if m.account_id != self.account_id and m.status == ACTIVE]
                if not victims:
                    return "impersonate: need another member"
                victim = random.choice(victims)
                c = 1 << 31
                H = enc(LABEL_MESSAGE, state.group_id, U64(state.epoch), state.hash, victim.account_id, U96(c),
                        counter_nonce(c))
                envelope = enc(H, os.urandom(16), os.urandom(16))     # random bytes, signed with MY key
                self.api.send_message(b64e(envelope), b64e(signatures.sign(self.private_key, envelope)))
            elif kind == "claim-level":
                state_now = self.state(self.sync_state()["active"])
                _c, _d, req, info = self._login_request(state_now, "policy-check-3", forge_level=3)
                r = self.api.policy_check(req)
                failed = [c for c in r["checks"] if not c["ok"]]
                verdict = "accepted (unexpected!)" if r["accepted"] else "REFUSED by relay"
                return (f"claim-level -> {verdict}: credential edited from level {info['level']} to 3; "
                        + "; ".join(f"{c['check']}: {c['detail']}" for c in failed[:2]))
            elif kind == "replay":
                mine = [h for h in self.store["history"] if h.get("kind") == "own" and h["epoch"] == epoch]
                if not mine:
                    return "replay: send a message first"
                all_msgs = self.api.messages(mine[-1]["seq"] - 1)
                m = all_msgs[0]
                r = self.api.send_message(m["envelope"], m["signature"])
                return f"replay -> accepted as duplicate={r['duplicate']} (same message, not shown twice)"
            elif kind == "old-key":
                older = [int(e) for e in self.store["epoch_keys"] if int(e) < epoch]
                if not older:
                    return "old-key: no older epoch key on this device"
                oe = max(older)
                c = reserve_counter(self.store, oe)
                envelope, sig = encrypt_message(self.state(oe), self.epoch_key(oe), self.private_key,
                                                self.account_id, c, "stale")
                self.api.send_message(b64e(envelope), b64e(sig))
            else:
                raise MemberError("unknown attack")
        except ApiError as e:
            return f"{kind} -> REFUSED by relay ({e.status} {e.detail})"
        return f"{kind} -> accepted (unexpected!)"
