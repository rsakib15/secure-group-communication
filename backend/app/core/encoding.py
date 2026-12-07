"""Canonical encoding  Enc(...)   — design §2.3

WHY: signatures and hashes work on bytes. If two programs turned the same object
into different bytes, a valid signature would look invalid (or worse, two different
objects could produce the same bytes). So every signed/hashed object in this
project is turned into bytes by ONE strict rule:

    each field  =  type tag (1 byte) | length (4 bytes, big-endian) | value bytes

    enc("pgc/v1/credential", group_id, U8(2))
      -> [TUPLE | len | [STR|len|"pgc/v1/credential"] [BYTES|len|group_id] [U8|1|02]]

Integers have fixed widths (U8, U64, U96), and the decoder rejects anything that
is not exactly what the encoder would produce.
"""
from __future__ import annotations

import struct

TAG_BYTES, TAG_STR, TAG_U8, TAG_U64, TAG_U96, TAG_TUPLE = 1, 2, 3, 4, 5, 7
MAX_FIELD_LEN = 1 << 20  # 1 MiB per field


class EncodingError(ValueError):
    pass


class _FixedInt(int):
    BITS = 0
    TAG = 0

    def __new__(cls, v):
        v = int(v)
        if not 0 <= v < (1 << cls.BITS):
            raise EncodingError(f"{cls.__name__} out of range: {v}")
        return super().__new__(cls, v)


class U8(_FixedInt):
    BITS, TAG = 8, TAG_U8


class U64(_FixedInt):
    BITS, TAG = 64, TAG_U64


class U96(_FixedInt):
    BITS, TAG = 96, TAG_U96


def _field(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + struct.pack(">I", len(payload)) + payload


def encode_value(v) -> bytes:
    if isinstance(v, bool):
        raise EncodingError("bool is not encodable")
    if isinstance(v, (bytes, bytearray)):
        return _field(TAG_BYTES, bytes(v))
    if isinstance(v, str):
        return _field(TAG_STR, v.encode("utf-8"))
    if isinstance(v, _FixedInt):
        return _field(v.TAG, int(v).to_bytes(v.BITS // 8, "big"))
    if isinstance(v, (tuple, list)):
        return _field(TAG_TUPLE, b"".join(encode_value(x) for x in v))
    if isinstance(v, int):
        raise EncodingError("plain int: wrap it in U8/U64/U96 to fix its width")
    raise EncodingError(f"unsupported type {type(v)}")


def enc(*items) -> bytes:
    """Enc(a, b, c, ...) — encodes the items as one tuple."""
    return encode_value(tuple(items))


_INT_WIDTH = {TAG_U8: (1, U8), TAG_U64: (8, U64), TAG_U96: (12, U96)}


def _decode_one(buf: bytes, pos: int):
    if pos + 5 > len(buf):
        raise EncodingError("truncated header")
    tag = buf[pos]
    (length,) = struct.unpack(">I", buf[pos + 1: pos + 5])
    if length > MAX_FIELD_LEN:
        raise EncodingError("field too long")
    start, end = pos + 5, pos + 5 + length
    if end > len(buf):
        raise EncodingError("truncated value")
    payload = buf[start:end]
    if tag == TAG_BYTES:
        return payload, end
    if tag == TAG_STR:
        try:
            return payload.decode("utf-8"), end
        except UnicodeDecodeError as e:
            raise EncodingError("invalid utf-8") from e
    if tag in _INT_WIDTH:
        width, cls = _INT_WIDTH[tag]
        if length != width:
            raise EncodingError("wrong integer width")
        return cls(int.from_bytes(payload, "big")), end
    if tag == TAG_TUPLE:
        items, p = [], start
        while p < end:
            item, p = _decode_one(buf[:end], p)
            items.append(item)
        return tuple(items), end
    raise EncodingError(f"unknown tag {tag}")


def decode(buf: bytes):
    """Strictly decode bytes produced by enc(). Trailing or malformed bytes are rejected."""
    value, end = _decode_one(bytes(buf), 0)
    if end != len(buf):
        raise EncodingError("trailing bytes")
    if encode_value(value) != bytes(buf):
        raise EncodingError("non-canonical encoding")
    return value


def expect(t, types: list, label: str | None = None):
    """Check a decoded tuple has the expected field types (and domain label in field 0)."""
    if not isinstance(t, tuple) or len(t) != len(types):
        raise EncodingError(f"expected a tuple of {len(types)} fields")
    for i, (value, typ) in enumerate(zip(t, types)):
        if typ is not None and not isinstance(value, typ):
            raise EncodingError(f"field {i}: expected {typ.__name__}")
    if label is not None and t[0] != label:
        raise EncodingError(f"wrong label {t[0]!r}, expected {label!r}")
    return t
