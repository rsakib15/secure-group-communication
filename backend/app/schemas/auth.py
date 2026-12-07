"""Request/response shapes for login. Binary fields travel as base64 (or hex for ids);
the server always decodes them back to the exact signed bytes."""
from pydantic import BaseModel


class ChallengeRequest(BaseModel):
    account_id: str      # hex
    op: str
    epoch: int


class LoginRequest(BaseModel):
    credential_body: str
    credential_signature: str
    login_body: str
    login_signature: str


class AdminLoginRequest(BaseModel):
    nonce: str           # hex
    signature: str       # base64


class CheckResult(BaseModel):
    check: str
    ok: bool
    detail: str = ""


class LoginResponse(BaseModel):
    token: str
    key_only: bool
    epoch: int
    checks: list[CheckResult]


class PolicyCheckResponse(BaseModel):
    accepted: bool
    checks: list[CheckResult]
