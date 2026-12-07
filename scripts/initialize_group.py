import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import client
from client.admin_flow import AdminFlow
from client.api_client import ApiClient

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument("--relay", default="http://127.0.0.1:8000")
    a = ap.parse_args()
    alice = AdminFlow(
        os.path.join(a.data, "deploy"),
        os.path.join(a.data, "admin"),
        ApiClient(a.relay),
    )
    alice.connect()
    print("\n".join(alice.log))
    print(f"Group is live. Active epoch: {alice.current_epoch}")
