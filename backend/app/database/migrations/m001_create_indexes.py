"""Migration 001: indexes.

The UNIQUE index on messages (epoch, sender, counter) is a database-level guarantee
that a sender's counter can never be accepted twice in the same epoch.
"""
from pymongo import ASCENDING


def create_indexes(db):
    db.messages.create_index([("epoch", ASCENDING), ("sender", ASCENDING), ("counter", ASCENDING)], unique=True)
    db.messages.create_index([("seq", ASCENDING)], unique=True)
    db.registrations.create_index([("status", ASCENDING)])
