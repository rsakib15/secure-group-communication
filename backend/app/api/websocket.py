import asyncio

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

router = APIRouter()
POLL_SECONDS = 0.5


@router.websocket("/ws")
async def notifications(websocket: WebSocket, token: str = ""):
    relay = websocket.app.state.relay
    await websocket.accept()
    last_seq, last_epoch = None, None
    try:
        while True:
            with relay.lock:
                valid = token in relay.auth.sessions or token in relay.auth.admin_tokens
                status = relay.groups.status()
                seq = relay.messaging.repo.latest_seq()
            if not valid:
                await websocket.send_json(
                    {"type": "closed", "reason": "session-invalid"}
                )
                await websocket.close()
                return
            epoch = (status["active_epoch"], status["staged_epoch"], status["frozen"])
            if epoch != last_epoch:
                await websocket.send_json(
                    {
                        "type": "epoch",
                        "active_epoch": epoch[0],
                        "staged_epoch": epoch[1],
                        "frozen": epoch[2],
                    }
                )
                last_epoch = epoch
            if seq != last_seq:
                await websocket.send_json({"type": "messages", "latest_seq": seq})
                last_seq = seq
            await asyncio.sleep(POLL_SECONDS)
    except WebSocketDisconnect:
        return
