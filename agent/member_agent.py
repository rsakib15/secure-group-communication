"""Members' agent: sign-up, login and the protocol for every signed-in member.

SIGN-UP   username + display name + password -> new key pair, profile encrypted with the
          password (salted scrypt), then the join request is sent automatically.
          The USERNAME is private: it is only used to sign in and never leaves this agent.
          The DISPLAY NAME is what the group sees. They must be different, so nobody can
          guess your username from your name in the chat.
STORAGE   each account is one MongoDB document (client/crypto/account_db.py): the salted
          password hash plus the AES-GCM-encrypted vault, keyed by a hash of the username.
          Nothing about members is kept in files on the agent.
LOGIN     password checked against the salted hash, profile decrypted into memory, the
          member's protocol starts: verify the state chain, solve a fresh login challenge,
          receive K_e (plus keys of epochs missed while logged out), announce "logged in".
LOGOUT    (button, or 5 minutes without activity) announce "logged out", close the relay
          session, forget the decrypted profile.

While signed in, MemberFlow.tick() runs every second, so challenges after an epoch
change are solved automatically. Each member's keys stay in that member's encrypted
file (a volume the relay cannot read). On a real deployment each person runs their own
agent on their own device; for a one-laptop demo one agent serves several members.
"""

from __future__ import annotations

import os
import re

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from app.core.signatures import fingerprint
from app.utils.fastapi_app import make_fastapi
from client.api_client import ApiClient, ApiError
from client.crypto.account_db import (
    AccountRecord,
    AccountTaken,
    connect_accounts,
    display_key,
)
from client.crypto.key_storage import VaultError
from client.member_flow import MemberError, MemberFlow, create_profile
from agent.runner import Runner
from agent.sessions import SessionManager, bearer


class SignUp(BaseModel):
    username: str
    display_name: str
    password: str
    note: str = ""


class LogIn(BaseModel):
    username: str
    password: str


class LogOut(BaseModel):
    reason: str = "logout"  # "logout" | "idle"


class Text(BaseModel):
    text: str


class PolicyRun(BaseModel):
    threshold: int = 2


class Attack(BaseModel):
    kind: str


USERNAME = re.compile(r"[A-Za-z0-9_\-]{3,24}")
DISPLAY_NAME = re.compile(r"[A-Za-z0-9_\- ]{1,24}")


def _plain(s: str) -> str:
    """lower-case letters and digits only: 'Bob_Smith' and 'bob smith' compare equal."""
    return re.sub(r"[^a-z0-9]", "", s.lower())


def username_visible_in(username: str, display_name: str) -> bool:
    """True if the display name gives the username away (same, or one contains the other)."""
    u, d = _plain(username), _plain(display_name)
    if not u or not d:
        return False
    if u == d:
        return True
    shorter, longer = sorted((u, d), key=len)
    return len(shorter) >= 3 and shorter in longer


def env_flag(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None or not value.strip():
        return default
    return value.strip().lower() not in ("0", "false", "no", "off")


def create_member_agent(
    data_dir: str,
    relay_url: str,
    idle_seconds: float | None = None,
    mongo_uri: str | None = None,
    accounts=None,
    auto_reconnect: bool | None = None,
) -> FastAPI:
    app = make_fastapi("Members' agent")
    if auto_reconnect is None:
        auto_reconnect = env_flag("AUTO_RECONNECT", True)
    deploy = os.path.join(data_dir, "deploy")
    if accounts is None:
        accounts = connect_accounts(
            mongo_uri or os.getenv("MONGO_URI", "mongodb://localhost:27017")
        )
    runner = Runner()
    sessions = (
        SessionManager(idle_seconds) if idle_seconds is not None else SessionManager()
    )
    flows: dict[str, MemberFlow] = {}  # only members who are signed in right now

    def sign_out(name: str, reason: str):
        flow = flows.get(name)
        if flow is None:
            return
        with runner.lock(name):
            try:
                flow.sign_out(reason)
            finally:
                runner.remove(name)
                flows.pop(name, None)
                flow.store.lock()  # forget decrypted keys

    def idle_check():
        for name in sessions.expired():
            sign_out(name, "idle")

    runner.add("__idle__", idle_check)

    def start(name: str, flow: MemberFlow) -> str:
        if name not in flows:
            flow.announce_online = True
            flow._event("signed in")
            flows[name] = flow
            runner.add(name, flow.tick)
        return sessions.create(name)

    def current(authorization: str | None = Header(default=None)) -> tuple[str, str]:
        token = bearer(authorization)
        name = sessions.user(token)
        if name is None or name not in flows:
            raise HTTPException(
                401, "not signed in (or signed out after 5 minutes of inactivity)"
            )
        return name, token

    def path_of(username: str) -> AccountRecord:
        """The member's account document in MongoDB (looked up by a hash of the username)."""
        return AccountRecord(accounts, username)

    def display_name_taken(display_name: str) -> bool:
        return (
            accounts.count_documents(
                {"display_key": display_key(display_name)}, limit=1
            )
            > 0
        )

    @app.post("/auth/signup")
    def signup(req: SignUp):
        username = req.username.strip().lower()
        display_name = " ".join(req.display_name.split())
        if not USERNAME.fullmatch(username):
            raise HTTPException(400, "username: 3-24 letters, digits, _ or -")
        if not DISPLAY_NAME.fullmatch(display_name):
            raise HTTPException(
                400, "display name: 1-24 letters, digits, spaces, _ or -"
            )
        if username_visible_in(username, display_name):
            raise HTTPException(
                400,
                "your display name must not reveal your username: choose a different one",
            )
        if path_of(username).exists():
            raise HTTPException(409, "that username is already taken")
        if display_name_taken(display_name):
            raise HTTPException(
                409, "that display name is already used by another member"
            )
        try:
            create_profile(
                path_of(username), deploy, relay_url, display_name, req.password
            )
        except (MemberError, VaultError, AccountTaken) as e:
            raise HTTPException(409 if "taken" in str(e) else 400, str(e))
        flow = MemberFlow(
            path_of(username),
            req.password,
            ApiClient(relay_url),
            auto_reconnect=auto_reconnect,
        )
        flow._event(
            "account created: new key pair generated on this device, encrypted with your password"
        )
        try:
            flow.register(req.note.strip())
        except (ApiError, MemberError) as e:
            path_of(username).delete()
            raise HTTPException(400, f"could not send the join request: {e}")
        return {
            "token": start(username, flow),
            "username": username,
            "display_name": display_name,
        }

    @app.post("/auth/login")
    def login(req: LogIn):
        username = req.username.strip().lower()
        if not USERNAME.fullmatch(username) or not path_of(username).exists():
            raise HTTPException(401, "wrong username or password")
        try:
            flow = flows.get(username) or MemberFlow(
                path_of(username),
                req.password,
                ApiClient(relay_url),
                auto_reconnect=auto_reconnect,
            )
            if username in flows:
                MemberFlow(
                    path_of(username),
                    req.password,
                    ApiClient(relay_url),
                    auto_reconnect=auto_reconnect,
                )
        except VaultError:
            raise HTTPException(401, "wrong username or password")
        return {
            "token": start(username, flow),
            "username": username,
            "display_name": flow.handle,
        }

    @app.post("/auth/logout")
    def logout(req: LogOut, who=Depends(current)):
        name, token = who
        sessions.end(token)
        sign_out(name, "idle" if req.reason == "idle" else "logout")
        return {"ok": True}

    @app.post("/auth/activity")
    def activity(who=Depends(current)):
        sessions.touch(who[1])
        return {"seconds_left": sessions.seconds_left(who[1])}

    @app.get("/auth/session")
    def session(who=Depends(current)):
        return {
            "username": who[0],
            "idle_timeout": sessions.idle_seconds,
            "seconds_left": sessions.seconds_left(who[1]),
        }

    def locked(name):
        return runner.lock(name)

    @app.get("/me")
    def me(who=Depends(current)):
        name, token = who
        f = flows[name]
        with locked(name):
            cred = f.credential()
            e = f.session_epoch
            return {
                "username": name,
                "handle": f.handle,
                "status": f.store["status"],
                "phase": f.phase,
                "epoch": e,
                "group_epoch": f.store["active_epoch"],
                "level": cred.level if cred else None,
                "fingerprint": f.fingerprint,
                "account_id": f.account_id.hex(),
                "has_key": bool(e and f.has_key(e)),
                "next_counter": f.store["counters"].get(str(e), 0) if e else None,
                "outbox": len(f.store["outbox"]),
                "last_login": f.last_login,
                "log": f.events[-300:],
                "error": runner.errors.get(name),
                "seconds_left": sessions.seconds_left(token),
                "idle_timeout": sessions.idle_seconds,
                "auto_reconnect": f.auto_reconnect,
                "reconnect_needed": f.reconnect_needed,
            }

    @app.get("/me/messages")
    def messages(after: int = 0, who=Depends(current)):
        name = who[0]
        with locked(name):
            return [
                {**h, "index": i}
                for i, h in enumerate(flows[name].store["history"])
                if i >= after
            ]

    @app.post("/me/messages")
    def send(req: Text, who=Depends(current)):
        name = who[0]
        sessions.touch(who[1])
        text = req.text.strip()
        if not text:
            raise HTTPException(400, "empty message")
        f = flows[name]
        with locked(name):
            try:
                result = f.send(text)
                f.fetch_messages()
            except (MemberError, ApiError) as e:
                raise HTTPException(409, str(e))
        if not result["ok"]:
            raise HTTPException(409, f"relay refused: {result['detail']}")
        return result

    @app.get("/me/members")
    def members(who=Depends(current)):
        name = who[0]
        f = flows[name]
        with locked(name):
            hi = f.store.get("highest")
            if not hi:
                return {"epoch": None, "members": []}
            st = f.state(hi["epoch"])
            online = f.online_members()
            rows = []
            for m in sorted(
                st.members.values(), key=lambda m: (not m.is_active, m.handle)
            ):
                o = online.get(m.account_id.hex(), {})
                rows.append(
                    {
                        "handle": m.handle,
                        "account_id": m.account_id.hex(),
                        "level": m.level,
                        "serial": m.serial,
                        "status": m.status,
                        "fingerprint": fingerprint(m.public_key),
                        "online": bool(o.get("online")) and m.is_active,
                        "since": o.get("since"),
                        "me": m.account_id == f.account_id,
                    }
                )
            return {
                "epoch": st.epoch,
                "hash": st.hash.hex(),
                "prev_hash": st.prev_hash.hex(),
                "members": rows,
            }

    @app.post("/me/reconnect")
    def reconnect(who=Depends(current)):
        name = who[0]
        sessions.touch(who[1])
        with locked(name):
            try:
                return flows[name].relogin()
            except ApiError as e:
                raise HTTPException(409, f"relay refused the login: {e.detail}")
            except MemberError as e:
                raise HTTPException(409, str(e))

    @app.post("/me/policy-check")
    def policy_check(req: PolicyRun, who=Depends(current)):
        name = who[0]
        sessions.touch(who[1])
        with locked(name):
            try:
                return flows[name].policy_demo(req.threshold)
            except (MemberError, ApiError) as e:
                raise HTTPException(409, str(e))

    @app.post("/me/attack")
    def attack(req: Attack, who=Depends(current)):
        name = who[0]
        sessions.touch(who[1])
        with locked(name):
            try:
                return {"result": flows[name].attack(req.kind)}
            except (MemberError, ApiError) as e:
                raise HTTPException(409, str(e))

    app.state.sessions, app.state.flows = sessions, flows
    return app
