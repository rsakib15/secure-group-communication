class StateRepository:
    def __init__(self, db):
        self.db = db

    # ---- epoch states
    def save_state(self, epoch: int, body: bytes, signature: bytes, state_hash: bytes):
        self.db.epoch_states.replace_one(
            {"_id": epoch},
            {"_id": epoch, "body": body, "signature": signature, "hash": state_hash},
            upsert=True,
        )

    def get_state(self, epoch: int):
        doc = self.db.epoch_states.find_one({"_id": epoch})
        return (doc["body"], doc["signature"]) if doc else None

    def states_after(self, epoch: int) -> list[dict]:
        return list(self.db.epoch_states.find({"_id": {"$gt": epoch}}).sort("_id", 1))

    # ---- freeze / activation records
    def save_record(self, kind: str, epoch: int, body: bytes, signature: bytes):
        self.db.records.replace_one(
            {"_id": f"{kind}-{epoch}"},
            {
                "_id": f"{kind}-{epoch}",
                "kind": kind,
                "epoch": epoch,
                "body": body,
                "signature": signature,
            },
            upsert=True,
        )

    def get_record(self, kind: str, epoch: int):
        return self.db.records.find_one({"_id": f"{kind}-{epoch}"})

    def records_after(self, kind: str, epoch: int) -> list[dict]:
        return list(
            self.db.records.find({"kind": kind, "epoch": {"$gt": epoch}}).sort(
                "epoch", 1
            )
        )

    # ---- status pointers
    def get_status(self) -> dict:
        doc = self.db.group_status.find_one({"_id": "status"})
        return doc or {
            "_id": "status",
            "active_epoch": None,
            "staged_epoch": None,
            "frozen": None,
        }

    def set_status(self, **fields):
        self.db.group_status.update_one(
            {"_id": "status"}, {"$set": fields}, upsert=True
        )
