import argparse
import getpass
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import client
from app.core.signatures import fingerprint
from client.admin_flow import setup

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument(
        "--force", action="store_true", help="overwrite an existing deployment"
    )
    ap.add_argument(
        "--if-missing",
        action="store_true",
        help="do nothing if the group already exists (Docker)",
    )
    ap.add_argument(
        "--admin-password",
        default=os.getenv("ADMIN_PASSWORD"),
        help="password for Alice's web console (or env ADMIN_PASSWORD; asked if missing)",
    )
    a = ap.parse_args()
    deploy, admin = os.path.join(a.data, "deploy"), os.path.join(a.data, "admin")
    if os.path.exists(os.path.join(deploy, "group.json")) and a.if_missing:
        print("Group already exists; keeping it.")
        sys.exit(0)
    if os.path.exists(os.path.join(deploy, "group.json")) and not a.force:
        sys.exit(
            "A deployment already exists. Use --force to replace it (this creates a NEW group)."
        )
    print("Generating Alice's signing key and the group ...")
    password = a.admin_password or getpass.getpass(
        "Choose Alice's console password (8+ characters): "
    )
    cfg = setup(deploy, admin, password)
    print(f"  group id         {cfg.group_id.hex()}")
    print(f"  Alice's key      {fingerprint(cfg.admin_public_key)}")
    print(
        f"PUBLIC  {deploy}/group.json                -> copy to the relay and to every member"
    )
    print(
        f"SECRET  {admin}/admin_secret.json                -> keep on Alice's computer only"
    )
    print("Alice's console password is stored only as a salted scrypt hash.")
