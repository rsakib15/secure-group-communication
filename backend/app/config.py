"""Application configuration, read from environment variables (or a .env file).

    MONGO_URI   mongodb://localhost:27017      real MongoDB server
                mongomock://                   in-memory MongoDB (no server needed; demos/tests)
    MONGO_DB    secure_group
    DEPLOY_DIR  data/deploy      folder with the PUBLIC file group.json
"""
import os
from dataclasses import dataclass

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:  # python-dotenv is optional
    pass


@dataclass
class Settings:
    mongo_uri: str = os.getenv("MONGO_URI", "mongodb://localhost:27017")
    mongo_db: str = os.getenv("MONGO_DB", "secure_group")
    deploy_dir: str = os.getenv("DEPLOY_DIR", "data/deploy")
    host: str = os.getenv("HOST", "127.0.0.1")
    port: int = int(os.getenv("PORT", "8000"))
