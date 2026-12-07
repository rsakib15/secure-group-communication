"""Local agent (runs on the user's side, next to the web UI).

    python -m agent --mode admin   --data data --relay http://127.0.0.1:8000 --port 8100
    python -m agent --mode members --data data --relay http://127.0.0.1:8000 --port 8200 --mongo mongodb://localhost:27017

The agent runs the protocol for its users (client/admin_flow.py, client/member_flow.py),
so all cryptography happens on the user's side, never on the relay.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import client  # noqa: E402,F401  (adds backend/ to the import path)

import uvicorn  # noqa: E402

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["admin", "members"], required=True)
    ap.add_argument("--data", default=os.getenv("DATA_DIR", "data"))
    ap.add_argument("--relay", default=os.getenv("RELAY_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--host", default=os.getenv("AGENT_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--mongo", default=os.getenv("MONGO_URI", "mongodb://localhost:27017"),
                    help="members' accounts database (mongomock:// = in memory)")
    a = ap.parse_args()
    if a.mode == "admin":
        from agent.admin_agent import create_admin_agent
        app, port = create_admin_agent(a.data, a.relay), a.port or 8100
    else:
        from agent.member_agent import create_member_agent
        app, port = create_member_agent(a.data, a.relay, mongo_uri=a.mongo), a.port or 8200
    print(f"{a.mode} agent on http://{a.host}:{port}  (relay {a.relay})", flush=True)
    uvicorn.run(app, host=a.host, port=port, log_level="warning")
