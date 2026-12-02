"""A small mock backend for local development and the test-suite.

    python -m nexbackend.devtools.mock_backend --name backend-1 --port 5000

Endpoints
  any method  /echo/...     JSON describing the request (method, path, query, headers, body size and sha256)
  GET         /health       200, or 503 after POST /__control/sick
  GET         /stream       streams 5 MiB in 64 KiB chunks
  GET         /slow?delay=  responds after <delay> seconds
  GET         /status/{n}   responds with HTTP status n
  WebSocket   /ws/...       echoes every message prefixed with "<name>:"
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib

import uvicorn
from fastapi import FastAPI, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, StreamingResponse


def create_mock_app(name: str = "mock") -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    state = {"sick": False}

    @app.get("/health")
    async def health() -> Response:
        if state["sick"]:
            return JSONResponse({"status": "sick", "backend": name}, status_code=503)
        return JSONResponse({"status": "ok", "backend": name})

    @app.post("/__control/sick")
    async def make_sick() -> dict:
        state["sick"] = True
        return {"sick": True}

    @app.post("/__control/heal")
    async def heal() -> dict:
        state["sick"] = False
        return {"sick": False}

    @app.get("/stream")
    @app.get("/api/stream")
    async def stream() -> StreamingResponse:
        async def chunks():
            for _ in range(80):
                yield b"x" * 65536
        return StreamingResponse(chunks(), media_type="application/octet-stream", headers={"Content-Length": str(80 * 65536)})

    @app.get("/slow")
    @app.get("/api/slow")
    async def slow(delay: float = 1.0) -> dict:
        await asyncio.sleep(delay)
        return {"backend": name}

    @app.get("/status/{code}")
    @app.get("/api/status/{code}")
    async def status(code: int) -> Response:
        # 1xx, 204 and 304 responses must not carry a body (it would corrupt the connection)
        bodyless = code < 200 or code in (204, 304)
        return Response(status_code=code, content=None if bodyless else b"status")

    @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
    async def echo(request: Request, path: str) -> Response:
        body = await request.body()
        payload = {
            "backend": name,
            "method": request.method,
            "path": request.url.path,
            "raw_path": request.scope.get("raw_path", b"").decode("latin-1"),
            "query": request.url.query,
            "headers": {k.lower(): v for k, v in request.headers.items()},
            "body_length": len(body),
            "body_sha256": hashlib.sha256(body).hexdigest(),
        }
        response = JSONResponse(payload)
        response.set_cookie("session", f"{name}-secret", httponly=True)
        return response

    @app.websocket("/{path:path}")
    async def ws_echo(websocket: WebSocket, path: str) -> None:
        wanted = websocket.scope.get("subprotocols") or []
        await websocket.accept(subprotocol=wanted[0] if wanted else None)
        try:
            while True:
                message = await websocket.receive()
                if message["type"] == "websocket.disconnect":
                    return
                if message.get("text") is not None:
                    await websocket.send_text(f"{name}:{message['text']}")
                elif message.get("bytes") is not None:
                    await websocket.send_bytes(message["bytes"])
        except WebSocketDisconnect:
            return

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="NexBackend mock backend (development only)")
    parser.add_argument("--name", default="backend")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()
    uvicorn.run(create_mock_app(args.name), host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
