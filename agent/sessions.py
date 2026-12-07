"""Web login sessions for an agent, with an idle timeout.

After a correct password the agent issues a random token (the browser keeps it in an
httpOnly cookie). Only real user activity (typing, clicking, moving the mouse) refreshes
it — the page's automatic polling does NOT — so a user who walks away is logged out
after IDLE_TIMEOUT_SECONDS (default 300 s = 5 minutes).
"""
from __future__ import annotations

import os
import secrets
import threading
import time

IDLE_TIMEOUT_SECONDS = float(os.getenv("IDLE_TIMEOUT_SECONDS", "300"))


class SessionManager:
    def __init__(self, idle_seconds: float = IDLE_TIMEOUT_SECONDS):
        self.idle_seconds = idle_seconds
        self._sessions: dict[str, dict] = {}       # token -> {"user": name, "last": time}
        self._lock = threading.Lock()

    def create(self, user: str) -> str:
        """One web session per user: logging in again replaces the previous session."""
        token = secrets.token_hex(32)
        with self._lock:
            self._sessions = {t: s for t, s in self._sessions.items() if s["user"] != user}
            self._sessions[token] = {"user": user, "last": time.monotonic()}
        return token

    def user(self, token: str | None) -> str | None:
        with self._lock:
            s = self._sessions.get(token or "")
            if s is None or time.monotonic() - s["last"] > self.idle_seconds:
                return None
            return s["user"]

    def touch(self, token: str) -> None:
        with self._lock:
            if token in self._sessions:
                self._sessions[token]["last"] = time.monotonic()

    def seconds_left(self, token: str) -> float:
        with self._lock:
            s = self._sessions.get(token)
            return max(0.0, self.idle_seconds - (time.monotonic() - s["last"])) if s else 0.0

    def end(self, token: str) -> str | None:
        with self._lock:
            s = self._sessions.pop(token, None)
            return s["user"] if s else None

    def expired(self) -> list[str]:
        """Remove sessions idle for too long; return their users."""
        now = time.monotonic()
        with self._lock:
            gone = [t for t, s in self._sessions.items() if now - s["last"] > self.idle_seconds]
            return [self._sessions.pop(t)["user"] for t in gone]


def bearer(authorization: str | None) -> str | None:
    return authorization[7:] if authorization and authorization.startswith("Bearer ") else None
