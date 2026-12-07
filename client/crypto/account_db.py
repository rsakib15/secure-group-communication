"""Members' accounts in MongoDB (database "secure_group_accounts", collection "accounts").

One document per member. It is the same record that used to be a profile file:

    _id            SHA-256("sgc/v1/username|" + username)   the username itself is NOT stored
    display_name   what the group sees (also inside the signed credential)
    display_key    display name in lower case, letters/digits only (unique index)
    account_id, public_key
    password       {salt, hash, n, r, p}     salted scrypt hash, never the password
    vault_salt, vault_kdf                    second salt, for the vault key
    vault          {nonce, ct}               AES-256-GCM: private key, epoch keys, counters,
                                             chat history, activity log (needs the password)
    created_at, updated_at

The relay's code never opens this database; only the members' agent does. Someone who
copies the database still needs each member's password to open their vault, and
scrypt + a per-user salt makes guessing passwords slow.
"""

from __future__ import annotations

import hashlib
import re
import time

from pymongo.errors import DuplicateKeyError

ACCOUNTS_DB = "secure_group_accounts"
_INTERNAL = ("_id", "display_name", "display_key", "created_at", "updated_at")


class AccountTaken(Exception):
    pass


def username_key(username: str) -> str:
    return hashlib.sha256(
        b"sgc/v1/username|" + username.strip().lower().encode()
    ).hexdigest()


def display_key(display_name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", display_name.lower())


def connect_accounts(uri: str, db_name: str = ACCOUNTS_DB):
    """The accounts collection (mongomock:// = in memory, for development and tests)."""
    if uri.startswith("mongomock://"):
        import mongomock

        client = mongomock.MongoClient()
    else:
        from pymongo import MongoClient

        client = MongoClient(uri, serverSelectionTimeoutMS=5000)
        client.admin.command("ping")
    accounts = client[db_name]["accounts"]
    accounts.create_index("display_key", unique=True)
    return accounts


class AccountRecord:
    """Where one member's encrypted profile is saved: a MongoDB document instead of a file.
    key_storage.Store reads and writes it exactly like a file."""

    def __init__(self, accounts, username: str):
        self.accounts = accounts
        self.key = username_key(username)

    def exists(self) -> bool:
        return self.accounts.count_documents({"_id": self.key}, limit=1) > 0

    def read(self) -> dict:
        doc = self.accounts.find_one({"_id": self.key})
        if doc is None:
            raise KeyError("unknown user")
        return {k: v for k, v in doc.items() if k not in _INTERNAL}

    def write(self, doc: dict, create: bool = False) -> None:
        now = time.time()
        full = {
            **doc,
            "_id": self.key,
            "display_name": doc.get("handle"),
            "display_key": display_key(doc.get("handle") or ""),
            "updated_at": now,
        }
        if create:
            try:
                self.accounts.insert_one({**full, "created_at": now})
            except DuplicateKeyError as e:
                raise AccountTaken(
                    "that username or display name is already taken"
                ) from e
        else:
            self.accounts.update_one({"_id": self.key}, {"$set": full})

    def delete(self) -> None:
        self.accounts.delete_one({"_id": self.key})

    def __repr__(self):
        return f"AccountRecord({self.key[:12]}…)"
