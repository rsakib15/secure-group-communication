"""Encrypted messaging: submit (checked, stored) and fetch (ciphertext only)."""
from fastapi import APIRouter, Depends

from app.dependencies import Relay, admin_only, get_relay, member_session
from app.schemas.message import MessageAccepted, MessageSubmit
from app.services.authentication_service import Session
from app.utils.validators import b64d

router = APIRouter(tags=["messages"])


@router.post("/messages", response_model=MessageAccepted)
def submit(req: MessageSubmit, s: Session = Depends(member_session), relay: Relay = Depends(get_relay)):
    with relay.lock:
        return relay.messaging.submit(s, b64d(req.envelope), b64d(req.signature))


@router.get("/messages")
def fetch(after: int = 0, s: Session = Depends(member_session), relay: Relay = Depends(get_relay)):
    with relay.lock:
        return {"messages": relay.messaging.fetch(after)}


@router.get("/admin/messages", dependencies=[Depends(admin_only)])
def admin_fetch(after: int = 0, relay: Relay = Depends(get_relay)):
    with relay.lock:
        return {"messages": relay.messaging.fetch(after)}
