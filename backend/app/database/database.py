"""MongoDB connection.

The relay stores ONLY public or encrypted data in MongoDB:
    epoch_states   signed epoch states (public)
    records        signed freeze / activation records (public)
    group_status   which epoch is active / staged / frozen
    registrations  signed registration requests
    credentials    Alice-signed credentials (public)
    messages       encrypted + signed message envelopes (ciphertext only)
    replay_state   highest accepted counter per (epoch, sender)
    sequences      counter used to number messages

Never stored here: epoch keys K_e, Alice's private key, members' private keys.
Login challenges and sessions are kept in memory on purpose: a relay restart
invalidates them (design §2.11.3) and members simply log in again.
"""
from pymongo import MongoClient

from app.database.migrations.m001_create_indexes import create_indexes


def connect(uri: str, db_name: str):
    if uri.startswith("mongomock://"):
        import mongomock  # in-memory MongoDB for demos and tests
        client = mongomock.MongoClient()
    else:
        client = MongoClient(uri, serverSelectionTimeoutMS=5000)
        client.admin.command("ping")  # fail fast with a clear error if MongoDB is not running
    db = client[db_name]
    create_indexes(db)
    return db
