from pymongo import MongoClient

from app.database.migrations.m001_create_indexes import create_indexes


def connect(uri: str, db_name: str):
    if uri.startswith("mongomock://"):
        import mongomock

        client = mongomock.MongoClient()
    else:
        client = MongoClient(uri, serverSelectionTimeoutMS=5000)
        client.admin.command("ping")
    db = client[db_name]
    create_indexes(db)
    return db
