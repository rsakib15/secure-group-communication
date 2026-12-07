"""FastAPI entry point — the RELAY.

Run from the project root:
    python backend/app/main.py                       (settings from .env / environment)
or with uvicorn directly:
    cd backend && uvicorn app.main:create_app --factory --port 8000

The relay stores and forwards. It never holds K_e or any private key.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # make `app` importable

from fastapi import FastAPI, Request  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402

from app.api import websocket  # noqa: E402
from app.api.routes import auth, groups, keys, members, messages  # noqa: E402
from app.config import Settings  # noqa: E402
from app.dependencies import Relay  # noqa: E402
from app.services.errors import RelayError  # noqa: E402
from app.utils.fastapi_app import make_fastapi  # noqa: E402
from app.utils.validators import ValidationError  # noqa: E402


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    app = make_fastapi("Secure Group Communication — relay")
    app.state.relay = Relay(settings)

    @app.exception_handler(RelayError)
    async def relay_error(_req: Request, exc: RelayError):
        return JSONResponse(status_code=exc.status, content={"detail": exc.code})

    @app.exception_handler(ValidationError)
    async def validation_error(_req: Request, exc: ValidationError):
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    for module in (groups, members, auth, keys, messages):
        app.include_router(module.router)
    app.include_router(websocket.router)
    return app


if __name__ == "__main__":
    import uvicorn
    s = Settings()
    print(f"Relay on http://{s.host}:{s.port}  (MongoDB: {s.mongo_uri}, deploy dir: {s.deploy_dir})")
    uvicorn.run(create_app(s), host=s.host, port=s.port, log_level="warning")
