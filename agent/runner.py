"""Keeps protocol flows running in the background, so the UI never has to.

Each flow (Alice, or one member) has its own lock. A background thread calls the
flow's periodic work every second; web requests take the same lock, so a flow is
never used by two threads at once.
"""
from __future__ import annotations

import threading
import time
import traceback


class Runner:
    def __init__(self, interval: float = 1.0):
        self.interval = interval
        self.jobs: dict[str, tuple[threading.Lock, callable]] = {}
        self.errors: dict[str, str] = {}
        self._guard = threading.Lock()
        threading.Thread(target=self._loop, daemon=True).start()

    def add(self, name: str, periodic) -> threading.Lock:
        lock = threading.Lock()
        with self._guard:
            self.jobs[name] = (lock, periodic)
        return lock

    def lock(self, name: str) -> threading.Lock:
        return self.jobs[name][0]

    def remove(self, name: str):
        with self._guard:
            self.jobs.pop(name, None)
        self.errors.pop(name, None)

    def _loop(self):
        while True:
            with self._guard:
                jobs = list(self.jobs.items())
            for name, (lock, periodic) in jobs:
                try:
                    with lock:
                        if self.jobs.get(name, (None,))[0] is not lock:
                            continue          # removed meanwhile (e.g. the user just signed out)
                        periodic()
                    self.errors.pop(name, None)
                except Exception as e:  # noqa: BLE001  (relay down, etc. — retry next round)
                    self.errors[name] = f"{type(e).__name__}: {e}"
                    if not isinstance(e, (ConnectionError, OSError)):
                        traceback.print_exc()
            time.sleep(self.interval)
