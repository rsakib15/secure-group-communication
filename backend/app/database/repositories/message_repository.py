"""Encrypted message envelopes and per-sender replay state R_{i,e}."""

import time

from pymongo import ReturnDocument


class MessageRepository:
    def __init__(self, db):
        self.db = db
        self.rebuild_replay_state()

    def next_seq(self) -> int:
        doc = self.db.sequences.find_one_and_update(
            {"_id": "messages"},
            {"$inc": {"value": 1}},
            upsert=True,
            return_document=ReturnDocument.AFTER,
        )
        return doc["value"]

    def find(self, epoch: int, sender: bytes, counter: int):
        return self.db.messages.find_one(
            {"epoch": epoch, "sender": sender.hex(), "counter": counter}
        )

    def insert(
        self,
        epoch: int,
        sender: bytes,
        counter: int,
        mid: bytes,
        envelope: bytes,
        signature: bytes,
    ) -> int:
        seq = self.next_seq()
        # unique index (epoch, sender, counter) makes a duplicate counter impossible
        self.db.messages.insert_one(
            {
                "seq": seq,
                "epoch": epoch,
                "sender": sender.hex(),
                "counter": counter,
                "mid": mid,
                "envelope": envelope,
                "signature": signature,
                "created_at": time.time(),
            }
        )
        return seq

    def after(self, seq: int, limit: int = 200) -> list[dict]:
        return list(
            self.db.messages.find({"seq": {"$gt": seq}}).sort("seq", 1).limit(limit)
        )

    def latest_seq(self) -> int:
        doc = self.db.messages.find_one(sort=[("seq", -1)])
        return doc["seq"] if doc else 0

    def last_counter(self, epoch: int, sender: bytes) -> int:
        doc = self.db.replay_state.find_one({"_id": f"{epoch}:{sender.hex()}"})
        return doc["R"] if doc else -1

    def set_last_counter(self, epoch: int, sender: bytes, counter: int):
        self.db.replay_state.replace_one(
            {"_id": f"{epoch}:{sender.hex()}"},
            {"_id": f"{epoch}:{sender.hex()}", "R": counter},
            upsert=True,
        )

    def rebuild_replay_state(self):
        best: dict[str, int] = {}
        for m in self.db.messages.find({}, {"epoch": 1, "sender": 1, "counter": 1}):
            k = f"{m['epoch']}:{m['sender']}"
            best[k] = max(best.get(k, -1), m["counter"])
        for k, r in best.items():
            self.db.replay_state.replace_one(
                {"_id": k}, {"_id": k, "R": r}, upsert=True
            )
