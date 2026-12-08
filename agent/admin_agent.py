"""Alice's agent: holds Alice's signing key and every epoch key; serves the admin pages.

Runs in its own container with its own volume (data/admin). The relay cannot read it.
Every second — whether or not Alice is signed in to the web console — it connects if
needed, delivers pending epoch keys, reads new messages (moderation view) and refreshes
the list of pending registrations. The web console itself requires Alice's password
(salted scrypt hash in admin_secret.json) and signs her out after 5 minutes idle.
"""

from __future__ import annotations

import os

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from app.utils.fastapi_app import make_fastapi
from agent.sessions import SessionManager, bearer

from app.core import signatures
from client.admin_flow import AdminError, AdminFlow
from client.api_client import ApiClient, ApiError
from agent.runner import Runner


class Password(BaseModel):
    password: str


class Approve(BaseModel):
    account_ids: list[str]
    level: int = 1


class Target(BaseModel):
    account_id: str


class Level(BaseModel):
    account_id: str
    level: int


def create_admin_agent(
    data_dir: str, relay_url: str, idle_seconds: float | None = None
) -> FastAPI:
    app = make_fastapi("Alice's agent")
    sessions = (
        SessionManager(idle_seconds) if idle_seconds is not None else SessionManager()
    )
    flow = AdminFlow(
        os.path.join(data_dir, "deploy"),
        os.path.join(data_dir, "admin"),
        ApiClient(relay_url),
    )
    state = {"connected": False, "pending": [], "deliveries": []}
    runner = Runner()

    def periodic():
        if not state["connected"]:
            flow.connect()
            state["connected"] = True
        try:
            flow.serve_key_requests()
            flow.read_messages()
            state["pending"] = flow.pending_registrations()
            state["deliveries"] = flow.deliveries()
        except ApiError as e:
            if e.status == 401:  # relay restarted: log in again next round
                state["connected"] = False
            raise

    lock = runner.add("alice", periodic)
    runner.add(
        "__idle__",
        lambda: [
            flow._log("console signed out after 5 minutes idle")
            for _ in sessions.expired()
        ],
    )

    def signed_in(authorization: str | None = Header(default=None)) -> str:
        token = bearer(authorization)
        if sessions.user(token) is None:
            raise HTTPException(
                401, "not signed in (or signed out after 5 minutes of inactivity)"
            )
        return token

    @app.post("/auth/login")
    def login(req: Password):
        if not flow.check_web_password(req.password):
            raise HTTPException(401, "wrong password")
        flow._log("Alice signed in to the console")
        return {"token": sessions.create("alice")}

    @app.post("/auth/logout")
    def logout(token: str = Depends(signed_in)):
        sessions.end(token)
        flow._log("Alice signed out of the console")
        return {"ok": True}

    @app.post("/auth/activity")
    def activity(token: str = Depends(signed_in)):
        sessions.touch(token)
        return {"seconds_left": sessions.seconds_left(token)}

    def act(fn):
        with lock:
            try:
                epoch = fn()
            except (AdminError, ApiError, ValueError) as e:
                raise HTTPException(400, str(e))
        return {
            "ok": True,
            "epoch": epoch if isinstance(epoch, int) else flow.current_epoch,
        }

    @app.get("/status", dependencies=[Depends(signed_in)])
    def status():
        with lock:
            st = flow.current_state()
            return {
                "connected": state["connected"],
                "error": runner.errors.get("alice"),
                "fingerprint": signatures.fingerprint(flow.cfg.admin_public_key),
                "group_id": flow.cfg.group_id.hex(),
                "epoch": st.epoch if st else None,
                "state_hash": st.hash.hex() if st else None,
                "keys_sent": flow.keys_sent,
                "idle_timeout": sessions.idle_seconds,
                "members": [
                    {
                        "account_id": m.account_id.hex(),
                        "handle": m.handle,
                        "level": m.level,
                        "serial": m.serial,
                        "status": m.status,
                        "fingerprint": signatures.fingerprint(m.public_key),
                    }
                    for m in flow.members()
                ],
                "pending": [
                    {
                        "account_id": r["account_id"].hex(),
                        "handle": r["handle"],
                        "note": r["note"],
                        "fingerprint": r["fingerprint"],
                    }
                    for r in state["pending"]
                ],
                "deliveries": [
                    {
                        **d,
                        "handle": flow._handle(
                            bytes.fromhex(d["account_id"]), d["epoch"]
                        ),
                    }
                    for d in state["deliveries"]
                ][-30:],
                "log": flow.log[-200:],
            }

    @app.get("/messages", dependencies=[Depends(signed_in)])
    def messages(after: int = 0):
        with lock:
            return [
                {
                    **{k: v for k, v in m.items() if k != "sender"},
                    "sender": m["sender"].hex() if m.get("sender") else None,
                }
                for m in flow.messages
                if m["seq"] > after
            ]

    @app.post("/approve", dependencies=[Depends(signed_in)])
    def approve(req: Approve):
        return act(
            lambda: flow.approve(
                [(bytes.fromhex(a), req.level) for a in req.account_ids]
            )
        )

    @app.post("/reject", dependencies=[Depends(signed_in)])
    def reject(req: Target):
        return act(lambda: flow.reject(bytes.fromhex(req.account_id)))

    @app.post("/revoke", dependencies=[Depends(signed_in)])
    def revoke(req: Target):
        return act(lambda: flow.revoke(bytes.fromhex(req.account_id)))

    @app.post("/reinstate", dependencies=[Depends(signed_in)])
    def reinstate(req: Level):
        return act(lambda: flow.reinstate(bytes.fromhex(req.account_id), req.level))

    @app.post("/level", dependencies=[Depends(signed_in)])
    def change_level(req: Level):
        return act(lambda: flow.change_level(bytes.fromhex(req.account_id), req.level))

    @app.post("/rotate", dependencies=[Depends(signed_in)])
    def rotate():
        return act(flow.rotate_key)

    return app
