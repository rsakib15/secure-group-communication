from pydantic import BaseModel


class MessageSubmit(BaseModel):
    envelope: str    # base64 Enc(H, C, T)
    signature: str   # base64 Ed25519 signature by the sender


class MessageAccepted(BaseModel):
    seq: int
    mid: str
    duplicate: bool
