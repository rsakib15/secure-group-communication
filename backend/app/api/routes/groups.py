"""Group state: public reads, and Alice's signed epoch transitions."""
from fastapi import APIRouter, Depends

from app.dependencies import Relay, admin_only, get_relay
from app.schemas.group import SignedObject, StageRequest
from app.utils.validators import b64d

router = APIRouter(tags=["groups"])


@router.get("/config")
def config(relay: Relay = Depends(get_relay)):
    """Same content as group.json. Clients do NOT trust this; they pin their own copy."""
    return relay.cfg.to_json()


@router.get("/status")
def status(relay: Relay = Depends(get_relay)):
    with relay.lock:
        return {**relay.groups.status(), "sessions": len(relay.auth.sessions)}


@router.get("/state")
def state_chain(since: int = 0, relay: Relay = Depends(get_relay)):
    """Signed states (and activation records) after epoch `since`. Clients verify each one."""
    with relay.lock:
        return relay.groups.chain_since(since)


@router.post("/admin/genesis", dependencies=[Depends(admin_only)])
def genesis(req: SignedObject, relay: Relay = Depends(get_relay)):
    with relay.lock:
        relay.groups.publish_genesis(b64d(req.body), b64d(req.signature))
        return {"ok": True, "epoch": 1}


@router.post("/admin/freeze", dependencies=[Depends(admin_only)])
def freeze(req: SignedObject, relay: Relay = Depends(get_relay)):
    with relay.lock:
        relay.epochs.freeze(b64d(req.body), b64d(req.signature))
        return {"ok": True}


@router.post("/admin/stage", dependencies=[Depends(admin_only)])
def stage(req: StageRequest, relay: Relay = Depends(get_relay)):
    with relay.lock:
        relay.epochs.stage(req.transition_id, b64d(req.state.body), b64d(req.state.signature),
                           [(b64d(c.body), b64d(c.signature)) for c in req.credentials])
        return {"ok": True}


@router.post("/admin/activate", dependencies=[Depends(admin_only)])
def activate(req: SignedObject, relay: Relay = Depends(get_relay)):
    with relay.lock:
        return {"ok": True, **relay.epochs.activate(b64d(req.body), b64d(req.signature))}
