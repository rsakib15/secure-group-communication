"""Create a FastAPI app with FastAPI's built-in OpenTelemetry telemetry switched off.

Why: FastAPI 0.165 calls opentelemetry's get_logger() with positional arguments, but
opentelemetry-api 1.46 made those arguments keyword-only, so with that combination
every request fails with HTTP 500. This project does not use telemetry. Older FastAPI
versions have no `telemetry` option, hence the fallback.
"""
from fastapi import FastAPI


def make_fastapi(title: str, version: str = "1.0") -> FastAPI:
    try:
        return FastAPI(title=title, version=version, telemetry={"tracing": False, "metrics": False, "logs": False})
    except TypeError:
        return FastAPI(title=title, version=version)
