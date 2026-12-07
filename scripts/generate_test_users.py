import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import client
from agent.member_agent import username_visible_in
from client.admin_flow import AdminFlow
from client.api_client import ApiClient
from client.crypto.account_db import AccountRecord, connect_accounts
from client.member_flow import MemberFlow, create_profile

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "users", nargs="+", help="username/DisplayName or username/DisplayName:level"
    )
    ap.add_argument("--approve", action="store_true")
    ap.add_argument("--data", default="data")
    ap.add_argument("--relay", default="http://127.0.0.1:8000")
    ap.add_argument(
        "--mongo", default=os.getenv("MONGO_URI", "mongodb://localhost:27017")
    )
    ap.add_argument(
        "--password",
        required=True,
        help="password for every created user (8+ characters)",
    )
    a = ap.parse_args()
    deploy = os.path.join(a.data, "deploy")
    accounts = connect_accounts(a.mongo)
    decisions = []
    for spec in a.users:
        spec, _, level = spec.partition(":")
        username, _, display = spec.partition("/")
        username = username.lower()
        if not display or username_visible_in(username, display):
            print(
                f"skip {spec}: give a display name that doesn't reveal the username (username/DisplayName)"
            )
            continue
        record = AccountRecord(accounts, username)
        if record.exists():
            print(f"skip {username}: account exists")
            continue
        create_profile(record, deploy, a.relay, display, a.password)
        m = MemberFlow(record, a.password, ApiClient(a.relay))
        m.register(note="test user")
        decisions.append((m.account_id, int(level or 1)))
        print(f"registered {display} (username {username}, key {m.fingerprint})")
    if a.approve and decisions:
        alice = AdminFlow(deploy, os.path.join(a.data, "admin"), ApiClient(a.relay))
        alice.connect()
        epoch = alice.approve(decisions)
        print(f"Alice approved {len(decisions)} member(s); new epoch {epoch}")
