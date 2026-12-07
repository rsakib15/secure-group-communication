"""Key delivery queue (design §2.8). The relay is only a mailbox here.

    member  -> POST /keys/request       "I logged in, please send me K_e"
    Alice   -> GET  /admin/key-requests  gets the member's SIGNED login record,
                                         re-verifies it herself, builds a sealed package
    Alice   -> POST /admin/key-packages  relay stores the sealed package
    member  -> GET  /keys/package        opens it (only she can)
    member  -> POST /keys/ack            signed receipt

The relay only checks that a package is signed by Alice; it can't read what's inside.
"""
import secrets
import time

from app.core import signatures
from app.models.key_package import key_ack_body
from app.services.authentication_service import Session
from app.services.errors import RelayError


class KeyService:
    def __init__(self, cfg):
        self.cfg = cfg
        self.requests: dict[str, dict] = {}   # request id -> {...}; in memory, tied to sessions

    def request(self, s: Session, missing_epochs: list[int] | None = None) -> str:
        """`missing_epochs` is only a HINT from the member (epochs it has no key for). Alice decides
        from her own signed registry which of them the member is entitled to."""
        for rid, kr in self.requests.items():
            if kr["token"] == s.token:
                return rid
        rid = secrets.token_hex(8)
        missing = sorted({int(e) for e in (missing_epochs or []) if 0 < int(e) < s.epoch})[-1000:]
        self.requests[rid] = {"token": s.token, "account_id": s.account_id.hex(), "epoch": s.epoch,
                              "session_id": s.session_id, "login": s.login_record, "missing": missing,
                              "package": None, "acked_at": None, "created_at": time.time()}
        return rid

    def pending(self) -> list[dict]:
        return [{"request_id": rid, "account_id": kr["account_id"], "epoch": kr["epoch"], "login": kr["login"],
                 "missing_epochs": kr["missing"]} for rid, kr in self.requests.items() if kr["package"] is None]

    def deliveries(self) -> list[dict]:
        return [{"request_id": rid, "account_id": kr["account_id"], "epoch": kr["epoch"],
                 "delivered": kr["package"] is not None, "acknowledged": kr["acked_at"] is not None,
                 "catch_up": max(0, len(kr["package"] or []) - 1)}
                for rid, kr in self.requests.items()]

    def store_packages(self, request_id: str, packages: list[tuple[bytes, bytes]]):
        kr = self.requests.get(request_id)
        if kr is None:
            raise RelayError(404, "unknown-key-request")
        if not packages or len(packages) > 1001:
            raise RelayError(400, "bad-package-count")
        for envelope, signature in packages:
            if not signatures.verify(self.cfg.admin_public_key, envelope, signature):
                raise RelayError(400, "package-not-signed-by-admin")
        kr["package"] = list(packages)

    def package_for(self, s: Session):
        for kr in self.requests.values():
            if kr["token"] == s.token and kr["package"]:
                return kr["package"]
        return None

    def acknowledge(self, s: Session, body: bytes, signature: bytes):
        pkg = self.package_for(s)
        if pkg is None:
            raise RelayError(404, "no-package")
        expected = key_ack_body(self.cfg.group_id, s.epoch, s.account_id, s.session_id, pkg[0][0])
        if body != expected or not signatures.verify(s.public_key, body, signature):
            raise RelayError(400, "bad-acknowledgement")
        for kr in self.requests.values():
            if kr["token"] == s.token:
                kr["acked_at"] = time.time()

    def drop_epochs_before(self, epoch: int):
        self.requests = {k: v for k, v in self.requests.items() if v["epoch"] >= epoch}
