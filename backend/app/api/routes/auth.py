"""Member login (challenge -> signed login -> session) and administrator login."""
from fastapi import APIRouter, Depends

from app.dependencies import Relay, any_session, get_relay
from app.schemas.auth import AdminLoginRequest, ChallengeRequest, LoginRequest, LoginResponse, PolicyCheckResponse
from app.services.authentication_service import Session
from app.utils.validators import b64d, hex32

router = APIRouter(tags=["auth"])


@router.post("/auth/challenge")
def challenge(req: ChallengeRequest, relay: Relay = Depends(get_relay)):
    with relay.lock:
        return relay.auth.issue_challenge(hex32(req.account_id), req.op, req.epoch)


@router.post("/auth/login", response_model=LoginResponse)
def login(req: LoginRequest, relay: Relay = Depends(get_relay)):
    with relay.lock:
        session, report = relay.auth.login(
            b64d(req.credential_body), b64d(req.credential_signature),
            b64d(req.login_body), b64d(req.login_signature),
            raw_record=req.model_dump())
        return {"token": session.token, "key_only": session.key_only, "epoch": session.epoch,
                "checks": report.checks}


@router.post("/auth/policy-check", response_model=PolicyCheckResponse)
def policy_check(req: LoginRequest, relay: Relay = Depends(get_relay)):
    """Demonstration of the access policy (t = 2 or 3): runs all five checks and reports
    each result, without creating a session."""
    with relay.lock:
        r = relay.auth.policy_check(b64d(req.credential_body), b64d(req.credential_signature),
                                    b64d(req.login_body), b64d(req.login_signature))
        return {"accepted": r.ok, "checks": r.checks}


@router.post("/auth/logout")
def logout(s: Session = Depends(any_session), relay: Relay = Depends(get_relay)):
    with relay.lock:
        relay.auth.logout(s.token)
        return {"ok": True}


@router.get("/auth/session")
def session_info(s: Session = Depends(any_session)):
    return {"epoch": s.epoch, "key_only": s.key_only, "op": s.op}


@router.post("/admin/challenge")
def admin_challenge(relay: Relay = Depends(get_relay)):
    with relay.lock:
        return {"nonce": relay.auth.admin_challenge().hex()}


@router.post("/admin/login")
def admin_login(req: AdminLoginRequest, relay: Relay = Depends(get_relay)):
    with relay.lock:
        return {"token": relay.auth.admin_login(hex32(req.nonce), b64d(req.signature))}
