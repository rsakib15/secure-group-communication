from pydantic import BaseModel


class SignedObject(BaseModel):
    """Any signed protocol object: canonical bytes + Ed25519 signature (both base64)."""
    body: str
    signature: str


class StageRequest(BaseModel):
    transition_id: str           # hex
    state: SignedObject
    credentials: list[SignedObject] = []


class SealedPackage(BaseModel):
    envelope: str
    signature: str


class KeyPackageUpload(BaseModel):
    request_id: str
    packages: list[SealedPackage]


class KeyRequest(BaseModel):
    missing_epochs: list[int] = []      # epochs the member has no key for (a hint for Alice)
