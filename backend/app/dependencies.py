"""Wiring: builds every service once, and provides FastAPI dependencies.

One lock (`relay.lock`) serializes every state-changing request, so challenge use,
message acceptance and epoch activation can never interleave (design §2.11.1).
"""
import threading

from fastapi import Header, Request

from app.config import Settings
from app.database.database import connect
from app.database.repositories.message_repository import MessageRepository
from app.database.repositories.registration_repository import CredentialRepository, RegistrationRepository
from app.database.repositories.state_repository import StateRepository
from app.models.group import GroupConfig
from app.services.authentication_service import AuthenticationService, Session
from app.services.epoch_service import EpochService
from app.services.errors import RelayError
from app.services.group_service import GroupService
from app.services.key_service import KeyService
from app.services.messaging_service import MessagingService
from app.services.registration_service import RegistrationService
from app.services.revocation_service import RevocationService


class Relay:
    def __init__(self, settings: Settings):
        self.lock = threading.RLock()
        self.cfg = GroupConfig.load(settings.deploy_dir)
        db = connect(settings.mongo_uri, settings.mongo_db)
        self.db = db
        regs, creds = RegistrationRepository(db), CredentialRepository(db)
        self.groups = GroupService(self.cfg, StateRepository(db))
        self.auth = AuthenticationService(self.groups)
        self.keys = KeyService(self.cfg)
        self.registration = RegistrationService(self.groups, regs, creds)
        self.messaging = MessagingService(self.groups, MessageRepository(db))
        self.revocation = RevocationService(self.auth, self.keys)
        self.epochs = EpochService(self.groups, regs, creds, self.revocation)


def get_relay(request: Request) -> Relay:
    return request.app.state.relay


def _token(authorization: str | None) -> str | None:
    if authorization and authorization.startswith("Bearer "):
        return authorization[7:]
    return None


def member_session(request: Request, authorization: str | None = Header(default=None)) -> Session:
    """A chat-capable session (active epoch)."""
    return get_relay(request).auth.session(_token(authorization))


def any_session(request: Request, authorization: str | None = Header(default=None)) -> Session:
    """Also accepts key-only sessions (logged into the staged epoch)."""
    return get_relay(request).auth.session(_token(authorization), allow_key_only=True)


def admin_only(request: Request, authorization: str | None = Header(default=None)) -> None:
    get_relay(request).auth.require_admin(_token(authorization))


__all__ = ["Relay", "RelayError", "get_relay", "member_session", "any_session", "admin_only"]
