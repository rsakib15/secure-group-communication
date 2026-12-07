"""Local storage for secrets, protected by the user's password.

PASSWORD HASHING WITH A SALT (signup / login)
    salt   = 16 random bytes, different for every user
    hash   = scrypt(password, salt, N=2^14, r=8, p=1)          -> stored, the password is NOT
    login  : recompute scrypt with the stored salt, compare in constant time
  The salt makes equal passwords produce different hashes, so precomputed
  ("rainbow") tables are useless; scrypt is deliberately slow and memory-hard,
  which makes guessing passwords expensive.

ENCRYPTED PROFILE (keys at rest)
    vault key = scrypt(password, vault_salt)                   a SECOND, independent salt
    vault     = AES-256-GCM(vault key, random nonce, profile JSON)
  The member's private key, epoch keys, counters and chat history are inside the
  vault. Without the password the file is useless. Only public fields (handle,
  account id, public key) and the password hash stay readable.

WHERE IT IS SAVED
  A store's location is either a file path (Alice's agent, tests) or a database
  record (members' accounts in MongoDB, see client/crypto/account_db.py). Both
  hold the same JSON document; only the place differs.
  File writes are crash-safe: temp file, fsync, atomic rename, owner-only permissions.
  A MongoDB replace is atomic per document. This matters for the message counter,
  which is saved BEFORE a message is encrypted.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1}
PROFILE_FORMAT = "sgc-profile-v1"


class VaultError(Exception):
    pass


# ------------------------------------------------------------------ files
def save_json(path: str, data: dict) -> None:
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def load_json(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


def _read(location) -> dict:
    if isinstance(location, str):
        return load_json(location)
    return location.read()                       # database record


def _write(location, doc: dict, create: bool = False) -> None:
    if isinstance(location, str):
        save_json(location, doc)
    else:
        location.write(doc, create=create)


# ------------------------------------------------------------------ passwords
def _scrypt(password: str, salt: bytes, params: dict) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=params["n"], r=params["r"], p=params["p"],
                          dklen=32, maxmem=64 * 1024 * 1024)


def hash_password(password: str) -> dict:
    """Salted password hash record: {salt, hash, n, r, p}. The password itself is never stored."""
    salt = os.urandom(16)
    return {"salt": salt.hex(), "hash": _scrypt(password, salt, SCRYPT).hex(), **SCRYPT}


def verify_password(password: str, record: dict) -> bool:
    computed = _scrypt(password, bytes.fromhex(record["salt"]), record)
    return hmac.compare_digest(computed, bytes.fromhex(record["hash"]))


def check_password_strength(password: str) -> None:
    if len(password) < 8:
        raise VaultError("password must be at least 8 characters")


# ------------------------------------------------------------------ stores
class Store:
    """A dict backed by a JSON file. Call .save() after every important change.

    Plain store:     Store(path)                         (Alice's agent: must run unattended)
    Protected store: Store.create_protected / open_protected   (members: password-encrypted)
    """

    def __init__(self, path: str, data: dict | None = None):
        self.path = path
        self.data = data if data is not None else load_json(path)
        self._header: dict | None = None      # set for protected stores
        self._vault_key: bytes | None = None

    def __getitem__(self, k):
        return self.data[k]

    def __setitem__(self, k, v):
        self.data[k] = v

    def get(self, k, default=None):
        return self.data.get(k, default)

    def save(self, create: bool = False):
        if self._vault_key is None:
            _write(self.path, self.data, create)
            return
        nonce = os.urandom(12)
        aad = _vault_aad(self._header)
        ct = AESGCM(self._vault_key).encrypt(nonce, json.dumps(self.data).encode(), aad)
        _write(self.path, {**self._header, "vault": {"nonce": nonce.hex(), "ct": ct.hex()}}, create)

    def lock(self):
        """Forget the decrypted contents and the vault key (logout)."""
        self.data, self._vault_key = {}, None

    # ---- protected (password) stores
    @staticmethod
    def create_protected(path: str, public: dict, data: dict, password: str) -> "Store":
        check_password_strength(password)
        vault_salt = os.urandom(16)
        store = Store(path, data)
        store._header = {"format": PROFILE_FORMAT, **public, "password": hash_password(password),
                         "vault_salt": vault_salt.hex(), "vault_kdf": SCRYPT}
        store._vault_key = _scrypt(password, vault_salt, SCRYPT)
        store.save(create=True)
        return store

    @staticmethod
    def open_protected(path: str, password: str) -> "Store":
        try:
            raw = _read(path)
        except (FileNotFoundError, KeyError) as e:
            raise VaultError("unknown user") from e
        if raw.get("format") != PROFILE_FORMAT:
            raise VaultError("not a protected profile")
        if not verify_password(password, raw["password"]):
            raise VaultError("wrong password")
        header = {k: v for k, v in raw.items() if k != "vault"}
        key = _scrypt(password, bytes.fromhex(raw["vault_salt"]), raw["vault_kdf"])
        try:
            plain = AESGCM(key).decrypt(bytes.fromhex(raw["vault"]["nonce"]), bytes.fromhex(raw["vault"]["ct"]),
                                        _vault_aad(header))
        except InvalidTag as e:
            raise VaultError("profile file was modified or is corrupted") from e
        store = Store(path, json.loads(plain))
        store._header, store._vault_key = header, key
        return store


def read_public(path: str) -> dict:
    """Public header of a protected profile (no password needed): handle, account id, public key."""
    raw = _read(path)
    return {k: raw.get(k) for k in ("handle", "account_id", "public_key")}


def location_exists(location) -> bool:
    if isinstance(location, str):
        return os.path.exists(location)
    return location.exists()


def _vault_aad(header: dict) -> bytes:
    """Bind the encrypted vault to its public header, so the two can't be swapped between files."""
    return f"sgc/v1/vault|{header.get('account_id')}|{header.get('public_key')}|{header.get('handle')}".encode()
