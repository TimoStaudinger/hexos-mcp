"""Bearer-token authentication as plain ASGI middleware (no framework dependency)."""

from __future__ import annotations

import hmac
import json
from typing import Any, Awaitable, Callable

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

HEALTH_PATH = "/healthz"


class BearerAuthMiddleware:
    """Reject every HTTP request without ``Authorization: Bearer <token>``.

    ``/healthz`` is answered directly (no auth, no TrueNAS access) for container
    health checks. Lifespan and other non-HTTP scopes pass through.
    """

    def __init__(self, app: ASGIApp, token: str):
        if not token:
            raise ValueError("token must not be empty")
        self.app = app
        self._token = token.encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if scope.get("path") == HEALTH_PATH:
            await _respond(send, 200, {"status": "ok"})
            return
        if not self._authorized(scope):
            await _respond(
                send, 401, {"error": "unauthorized"}, [(b"www-authenticate", b'Bearer realm="hexos-mcp"')]
            )
            return
        await self.app(scope, receive, send)

    def _authorized(self, scope: Scope) -> bool:
        for name, value in scope.get("headers") or []:
            if name.lower() == b"authorization":
                scheme, _, credential = value.partition(b" ")
                if scheme.lower() == b"bearer" and credential:
                    return hmac.compare_digest(credential.strip(), self._token)
                return False
        return False


async def _respond(send: Send, status: int, body: dict[str, Any], headers: list[tuple[bytes, bytes]] | None = None) -> None:
    payload = json.dumps(body).encode()
    await send({
        "type": "http.response.start",
        "status": status,
        "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode())]
        + (headers or []),
    })
    await send({"type": "http.response.body", "body": payload})
