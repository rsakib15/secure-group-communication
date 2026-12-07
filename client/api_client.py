"""HTTP + WebSocket client for the relay. Pure transport: no cryptography here.

Every method maps to one backend route, so it doubles as an API reference.
"""
from __future__ import annotations

import json
import queue
import threading

import httpx


class ApiError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(f"{status}: {detail}")
        self.status, self.detail = status, detail


class ApiClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8000", http: httpx.Client | None = None):
        self.base_url = base_url.rstrip("/")
        self.http = http or httpx.Client(base_url=self.base_url, timeout=15)
        self.token: str | None = None      # member session or admin token

    def _call(self, method: str, path: str, auth: bool = False, **kw):
        headers = {"Authorization": f"Bearer {self.token}"} if auth and self.token else {}
        r = self.http.request(method, path, headers=headers, **kw)
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail", r.text)
            except ValueError:
                detail = r.text
            raise ApiError(r.status_code, str(detail))
        return r.json()

    # ---- group / state
    def status(self):
        return self._call("GET", "/status")

    def state_chain(self, since: int):
        return self._call("GET", "/state", params={"since": since})

    # ---- registration
    def registration_challenge(self) -> str:
        return self._call("POST", "/register/challenge")["challenge"]

    def register(self, body: str, signature: str):
        return self._call("POST", "/register", json={"body": body, "signature": signature})

    def registration_status(self, account_id_hex: str) -> str:
        return self._call("GET", f"/register/status/{account_id_hex}")["status"]

    def credential(self, account_id_hex: str) -> dict:
        return self._call("GET", f"/credential/{account_id_hex}")

    # ---- member login
    def login_challenge(self, account_id_hex: str, op: str, epoch: int) -> dict:
        return self._call("POST", "/auth/challenge", json={"account_id": account_id_hex, "op": op, "epoch": epoch})

    def login(self, request: dict) -> dict:
        return self._call("POST", "/auth/login", json=request)

    def logout(self):
        return self._call("POST", "/auth/logout", auth=True)

    def policy_check(self, request: dict) -> dict:
        return self._call("POST", "/auth/policy-check", json=request)

    # ---- key delivery (member side)
    def request_key(self, missing_epochs: list[int] | None = None):
        return self._call("POST", "/keys/request", auth=True, json={"missing_epochs": missing_epochs or []})

    def key_packages(self) -> list:
        return self._call("GET", "/keys/package", auth=True)["packages"]

    def acknowledge_key(self, body: str, signature: str):
        return self._call("POST", "/keys/ack", auth=True, json={"body": body, "signature": signature})

    # ---- messages
    def send_message(self, envelope: str, signature: str) -> dict:
        return self._call("POST", "/messages", auth=True, json={"envelope": envelope, "signature": signature})

    def messages(self, after: int) -> list:
        return self._call("GET", "/messages", auth=True, params={"after": after})["messages"]

    # ---- administrator
    def admin_challenge(self) -> str:
        return self._call("POST", "/admin/challenge")["nonce"]

    def admin_login(self, nonce_hex: str, signature: str) -> str:
        self.token = self._call("POST", "/admin/login", json={"nonce": nonce_hex, "signature": signature})["token"]
        return self.token

    def publish_genesis(self, signed: dict):
        return self._call("POST", "/admin/genesis", auth=True, json=signed)

    def freeze(self, signed: dict):
        return self._call("POST", "/admin/freeze", auth=True, json=signed)

    def stage(self, transition_id: str, state: dict, credentials: list):
        return self._call("POST", "/admin/stage", auth=True,
                          json={"transition_id": transition_id, "state": state, "credentials": credentials})

    def activate(self, signed: dict):
        return self._call("POST", "/admin/activate", auth=True, json=signed)

    def pending_registrations(self) -> list:
        return self._call("GET", "/admin/registrations", auth=True)["registrations"]

    def reject_registration(self, account_id_hex: str):
        return self._call("POST", f"/admin/registrations/{account_id_hex}/reject", auth=True)

    def key_requests(self) -> list:
        return self._call("GET", "/admin/key-requests", auth=True)["requests"]

    def key_deliveries(self) -> list:
        return self._call("GET", "/admin/key-deliveries", auth=True)["deliveries"]

    def upload_key_packages(self, request_id: str, packages: list[dict]):
        return self._call("POST", "/admin/key-packages", auth=True,
                          json={"request_id": request_id, "packages": packages})

    def admin_messages(self, after: int) -> list:
        return self._call("GET", "/admin/messages", auth=True, params={"after": after})["messages"]


class NotificationListener:
    """Background thread: listens on ws://.../ws and puts events into `events` (a Queue).
    If the socket drops, the app still works — it falls back to periodic polling."""

    def __init__(self, base_url: str, token_getter):
        self.url = base_url.replace("http://", "ws://").replace("https://", "wss://") + "/ws"
        self.token_getter = token_getter
        self.events: queue.Queue = queue.Queue()
        self.connected = False
        self._stop = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def stop(self):
        self._stop.set()

    def _run(self):
        from websockets.sync.client import connect
        while not self._stop.is_set():
            token = self.token_getter()
            if not token:
                self._stop.wait(1.0)
                continue
            try:
                with connect(f"{self.url}?token={token}", open_timeout=5) as ws:
                    self.connected = True
                    for raw in ws:
                        event = json.loads(raw)
                        self.events.put(event)
                        if event.get("type") == "closed" or self._stop.is_set():
                            break
            except Exception:  # noqa: BLE001  (server down, token changed, ...)
                pass
            self.connected = False
            self._stop.wait(1.0)
