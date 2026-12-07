"""Registration (new users) and Alice's view of pending requests.
Approval and revocation are signed epoch transitions — see groups.py."""
from fastapi import APIRouter, Depends

from app.dependencies import Relay, admin_only, get_relay
from app.schemas.group import SignedObject
from app.utils.validators import b64d, hex32

router = APIRouter(tags=["members"])


@router.post("/register/challenge")
def registration_challenge(relay: Relay = Depends(get_relay)):
    with relay.lock:
        return {"challenge": relay.registration.new_challenge().hex()}


@router.post("/register")
def register(req: SignedObject, relay: Relay = Depends(get_relay)):
    with relay.lock:
        relay.registration.submit(b64d(req.body), b64d(req.signature))
        return {"status": "pending"}


@router.get("/register/status/{account_id}")
def registration_status(account_id: str, relay: Relay = Depends(get_relay)):
    with relay.lock:
        return {"status": relay.registration.status(hex32(account_id))}


@router.get("/credential/{account_id}")
def credential(account_id: str, relay: Relay = Depends(get_relay)):
    with relay.lock:
        return relay.registration.credential(hex32(account_id))


@router.get("/admin/registrations", dependencies=[Depends(admin_only)])
def pending_registrations(relay: Relay = Depends(get_relay)):
    with relay.lock:
        return {"registrations": relay.registration.pending()}


@router.post("/admin/registrations/{account_id}/reject", dependencies=[Depends(admin_only)])
def reject(account_id: str, relay: Relay = Depends(get_relay)):
    with relay.lock:
        relay.registration.reject(hex32(account_id))
        return {"ok": True}
