"""Input validation helpers shared by backend and client."""
import base64


class ValidationError(ValueError):
    pass


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    try:
        return base64.b64decode(text.encode(), validate=True)
    except Exception as e:  # noqa: BLE001
        raise ValidationError("invalid base64") from e


def hex32(text: str) -> bytes:
    try:
        b = bytes.fromhex(text)
    except ValueError as e:
        raise ValidationError("invalid hex") from e
    return require32(b)


def require32(b, what: str = "value") -> bytes:
    if not isinstance(b, bytes) or len(b) != 32:
        raise ValidationError(f"{what} must be 32 bytes")
    return b


def check_handle(handle: str) -> str:
    """A pseudonymous display name: 1-24 printable characters (not a real name)."""
    if not (1 <= len(handle) <= 24) or not handle.isprintable():
        raise ValidationError("handle must be 1-24 printable characters")
    return handle
