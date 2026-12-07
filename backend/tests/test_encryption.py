"""Primitives and canonical encoding (design §2.3)."""

import pytest

from app.core import encryption, key_exchange, signatures
from app.core.encoding import U8, U64, U96, EncodingError, decode, enc
from app.core.key_derivation import hkdf


def test_encoding_roundtrip_and_strictness():
    data = enc("label", b"\x01" * 32, U8(3), U64(7), U96(2**90), ("nested", b""))
    assert decode(data) == ("label", b"\x01" * 32, 3, 7, 2**90, ("nested", b""))
    with pytest.raises(EncodingError):
        decode(data + b"\x00")
    with pytest.raises(EncodingError):
        decode(data[:-1])
    with pytest.raises(EncodingError):
        enc(5)
    with pytest.raises(EncodingError):
        U8(256)
    assert enc(b"ab", b"c") != enc(b"a", b"bc")


def test_signatures():
    sk, pk = signatures.generate_keypair()
    sig = signatures.sign(sk, b"hello")
    assert signatures.verify(pk, b"hello", sig)
    assert not signatures.verify(pk, b"hellO", sig)
    _, other = signatures.generate_keypair()
    assert not signatures.verify(other, b"hello", sig)


def test_key_exchange_agrees_and_rejects_bad_points():
    a, A = key_exchange.generate_keypair()
    b, B = key_exchange.generate_keypair()
    assert key_exchange.shared_secret(a, B) == key_exchange.shared_secret(b, A)
    with pytest.raises(key_exchange.KeyExchangeError):
        key_exchange.shared_secret(a, bytes(32))


def test_hkdf_separates_contexts():
    assert hkdf(b"k" * 32, b"s", b"one") != hkdf(b"k" * 32, b"s", b"two")


def test_aes_gcm_detects_changes():
    key, nonce = b"k" * 32, bytes(12)
    ct, tag = encryption.encrypt(key, nonce, b"secret", b"header")
    assert encryption.decrypt(key, nonce, ct, tag, b"header") == b"secret"
    with pytest.raises(encryption.DecryptionError):
        encryption.decrypt(key, nonce, ct, tag, b"HEADER")
    with pytest.raises(encryption.DecryptionError):
        encryption.decrypt(key, nonce, bytes([ct[0] ^ 1]) + ct[1:], tag, b"header")
