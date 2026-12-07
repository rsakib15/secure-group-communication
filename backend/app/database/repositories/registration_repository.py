"""Registration requests (pending / approved / rejected) and published credentials."""
import time


class RegistrationRepository:
    def __init__(self, db):
        self.db = db

    def add(self, account_id: bytes, handle: str, body: bytes, signature: bytes):
        self.db.registrations.insert_one({"_id": account_id.hex(), "handle": handle, "body": body,
                                          "signature": signature, "status": "pending",
                                          "created_at": time.time()})

    def get(self, account_id: bytes):
        return self.db.registrations.find_one({"_id": account_id.hex()})

    def by_status(self, status: str) -> list[dict]:
        return list(self.db.registrations.find({"status": status}).sort("created_at", 1))

    def set_status(self, account_id: bytes, status: str, only_if: str | None = None):
        query = {"_id": account_id.hex()}
        if only_if:
            query["status"] = only_if
        self.db.registrations.update_one(query, {"$set": {"status": status}})


class CredentialRepository:
    def __init__(self, db):
        self.db = db

    def put(self, account_id: bytes, body: bytes, signature: bytes):
        self.db.credentials.replace_one({"_id": account_id.hex()},
                                        {"_id": account_id.hex(), "body": body, "signature": signature},
                                        upsert=True)

    def get(self, account_id: bytes):
        return self.db.credentials.find_one({"_id": account_id.hex()})
