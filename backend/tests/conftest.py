import os
import sys
import uuid

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [ROOT, os.path.join(ROOT, "backend")]

from fastapi.testclient import TestClient  # noqa: E402

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402
from client.admin_flow import AdminFlow, setup  # noqa: E402
from client.api_client import ApiClient  # noqa: E402
from client.member_flow import MemberFlow, create_profile  # noqa: E402

PASSWORD = "correct horse battery"


class World:
    def __init__(self, tmp: str):
        self.tmp = tmp
        self.deploy = os.path.join(tmp, "deploy")
        setup(self.deploy, os.path.join(tmp, "admin"), "admin-password-1")
        settings = Settings(mongo_uri="mongomock://", mongo_db=f"test_{uuid.uuid4().hex}", deploy_dir=self.deploy)
        self.app = create_app(settings)
        self.db = self.app.state.relay.db
        self.alice = AdminFlow(self.deploy, os.path.join(tmp, "admin"), self.client())
        self.alice.connect()

    def client(self) -> ApiClient:
        return ApiClient("http://testserver", http=TestClient(self.app))

    def new_member(self, handle: str, level: int = 1, approve: bool = True) -> MemberFlow:
        path = os.path.join(self.tmp, f"{handle}.json")
        create_profile(path, self.deploy, "http://testserver", handle, PASSWORD)
        m = MemberFlow(path, PASSWORD, api=self.client())
        m.register(note=f"I am {handle}")
        if approve:
            self.alice.approve([(m.account_id, level)])
            self.run(m)
        return m

    def login(self, member_or_path, password: str = PASSWORD) -> MemberFlow:
        path = member_or_path if isinstance(member_or_path, str) else member_or_path.store.path
        m = MemberFlow(path, password, api=self.client())
        m.announce_online = True
        return m

    def run(self, *members, rounds: int = 4):
        for _ in range(rounds):
            for m in members:
                m.tick()
            self.alice.serve_key_requests()


@pytest.fixture
def world(tmp_path):
    return World(str(tmp_path))


def texts(member) -> list[str]:
    return [h["text"] for h in member.store["history"]]
