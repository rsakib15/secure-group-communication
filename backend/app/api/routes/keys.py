"""Epoch-key delivery mailbox. The relay forwards sealed packages it cannot open."""
from fastapi import APIRouter, Depends

from app.dependencies import Relay, admin_only, any_session, get_relay
from app.schemas.group import KeyPackageUpload, KeyRequest, SignedObject
from app.services.authentication_service import Session
from app.utils.validators import b64d, b64e

router = APIRouter(tags=["keys"])


@router.post("/keys/request")
def request_key(req: KeyRequest | None = None, s: Session = Depends(any_session), relay: Relay = Depends(get_relay)):
    with relay.lock:
        return {"request_id": relay.keys.request(s, req.missing_epochs if req else [])}


@router.get("/keys/package")
def get_package(s: Session = Depends(any_session), relay: Relay = Depends(get_relay)):
    with relay.lock:
        pkgs = relay.keys.package_for(s)
        return {"packages": [{"envelope": b64e(e), "signature": b64e(sig)} for e, sig in pkgs] if pkgs else []}


@router.post("/keys/ack")
def acknowledge(req: SignedObject, s: Session = Depends(any_session), relay: Relay = Depends(get_relay)):
    with relay.lock:
        relay.keys.acknowledge(s, b64d(req.body), b64d(req.signature))
        return {"ok": True}


@router.get("/admin/key-requests", dependencies=[Depends(admin_only)])
def key_requests(relay: Relay = Depends(get_relay)):
    with relay.lock:
        return {"requests": relay.keys.pending()}


@router.get("/admin/key-deliveries", dependencies=[Depends(admin_only)])
def key_deliveries(relay: Relay = Depends(get_relay)):
    with relay.lock:
        return {"deliveries": relay.keys.deliveries()}


@router.post("/admin/key-packages", dependencies=[Depends(admin_only)])
def upload_package(req: KeyPackageUpload, relay: Relay = Depends(get_relay)):
    with relay.lock:
        relay.keys.store_packages(req.request_id, [(b64d(p.envelope), b64d(p.signature)) for p in req.packages])
        return {"ok": True}
