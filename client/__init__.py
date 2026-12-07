"""Client-side protocol library (runs on the user's side, inside the agents).

admin_flow.py   Alice's protocol steps        member_flow.py   a member's protocol steps
api_client.py   HTTP + WebSocket transport    crypto/          local keys, password vault, messages

It reuses the backend's library (backend/app/core and models) so both sides encode,
sign and verify identically."""
import os
import sys

_BACKEND = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend")
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)
