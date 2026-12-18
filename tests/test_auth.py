import asyncio
import unittest

from hexos_mcp.auth import BearerAuthMiddleware

TOKEN = "s" * 40


async def _inner(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"inner"})


def run(path="/mcp", headers=(), scope_type="http"):
    sent = []
    called = []

    async def inner(scope, receive, send):
        called.append(scope["type"])
        if scope["type"] == "http":
            await _inner(scope, receive, send)

    async def send(msg):
        sent.append(msg)

    async def receive():
        return {"type": "http.request"}

    mw = BearerAuthMiddleware(inner, TOKEN)
    asyncio.run(mw({"type": scope_type, "path": path, "headers": list(headers)}, receive, send))
    status = sent[0]["status"] if sent else None
    return status, called


class AuthTests(unittest.TestCase):
    def test_rejects_missing_and_wrong(self):
        self.assertEqual(run(), (401, []))
        self.assertEqual(run(headers=[(b"authorization", b"Bearer nope")]), (401, []))
        self.assertEqual(run(headers=[(b"authorization", b"Basic " + TOKEN.encode())]), (401, []))

    def test_accepts_valid(self):
        self.assertEqual(run(headers=[(b"authorization", b"Bearer " + TOKEN.encode())]), (200, ["http"]))
        self.assertEqual(run(headers=[(b"Authorization", b"bearer " + TOKEN.encode())]), (200, ["http"]))

    def test_health_is_open_but_does_not_reach_app(self):
        self.assertEqual(run(path="/healthz"), (200, []))

    def test_lifespan_passes_through(self):
        self.assertEqual(run(scope_type="lifespan"), (None, ["lifespan"]))

    def test_empty_token_rejected(self):
        with self.assertRaises(ValueError):
            BearerAuthMiddleware(_inner, "")
