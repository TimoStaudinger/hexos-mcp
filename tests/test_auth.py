import asyncio
import unittest

from hexos_mcp.auth import (
    PRINCIPAL_SCOPE_KEY,
    AnyOfAuthenticator,
    AuthMiddleware,
    BearerAuthMiddleware,
    Principal,
    StaticTokenAuthenticator,
    bearer_credential,
)

TOKEN = "s" * 40


async def _inner(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"inner"})


def run(path="/mcp", headers=(), scope_type="http", middleware=None):
    """Run one request through the middleware; return (status, inner scope types, sent messages, inner scopes)."""
    sent = []
    scopes = []

    async def inner(scope, receive, send):
        scopes.append(scope)
        if scope["type"] == "http":
            await _inner(scope, receive, send)

    async def send(msg):
        sent.append(msg)

    async def receive():
        return {"type": "http.request"}

    mw = middleware(inner) if middleware else BearerAuthMiddleware(inner, TOKEN)
    asyncio.run(mw({"type": scope_type, "path": path, "headers": list(headers)}, receive, send))
    status = sent[0]["status"] if sent else None
    return status, [s["type"] for s in scopes], sent, scopes


def bearer(token):
    return [(b"authorization", b"Bearer " + token.encode())]


class FixedAuthenticator:
    """Accepts exactly one bearer credential and returns a fixed principal."""

    def __init__(self, credential, principal):
        self.credential = credential.encode()
        self.principal = principal
        self.calls = 0

    async def authenticate(self, headers):
        self.calls += 1
        return self.principal if bearer_credential(headers) == self.credential else None


class BrokenAuthenticator:
    async def authenticate(self, headers):
        raise RuntimeError("verifier bug")


class AuthTests(unittest.TestCase):
    def test_rejects_missing_and_wrong(self):
        self.assertEqual(run()[:2], (401, []))
        self.assertEqual(run(headers=bearer("nope"))[:2], (401, []))
        self.assertEqual(run(headers=[(b"authorization", b"Basic " + TOKEN.encode())])[:2], (401, []))

    def test_accepts_valid(self):
        self.assertEqual(run(headers=bearer(TOKEN))[:2], (200, ["http"]))
        self.assertEqual(run(headers=[(b"Authorization", b"bearer " + TOKEN.encode())])[:2], (200, ["http"]))

    def test_health_is_open_but_does_not_reach_app(self):
        self.assertEqual(run(path="/healthz")[:2], (200, []))

    def test_lifespan_passes_through(self):
        self.assertEqual(run(scope_type="lifespan")[:2], (None, ["lifespan"]))

    def test_empty_token_rejected(self):
        with self.assertRaises(ValueError):
            BearerAuthMiddleware(_inner, "")
        with self.assertRaises(ValueError):
            StaticTokenAuthenticator("")

    def test_401_carries_challenge(self):
        _, _, sent, _ = run()
        self.assertIn((b"www-authenticate", b'Bearer realm="hexos-mcp"'), sent[0]["headers"])

    def test_principal_is_put_in_scope(self):
        _, _, _, scopes = run(headers=bearer(TOKEN))
        self.assertEqual(scopes[0][PRINCIPAL_SCOPE_KEY], Principal(subject="static-token"))


class BearerCredentialTests(unittest.TestCase):
    def test_parsing(self):
        self.assertEqual(bearer_credential(bearer("abc")), b"abc")
        self.assertEqual(bearer_credential([(b"authorization", b"Bearer   abc  ")]), b"abc")
        self.assertIsNone(bearer_credential([]))
        self.assertIsNone(bearer_credential([(b"authorization", b"Bearer ")]))
        self.assertIsNone(bearer_credential([(b"authorization", b"Basic abc")]))
        self.assertIsNone(bearer_credential([(b"x-api-key", b"abc")]))

    def test_only_first_authorization_header_counts(self):
        headers = [(b"authorization", b"Basic x"), (b"authorization", b"Bearer abc")]
        self.assertIsNone(bearer_credential(headers))


class PluggableAuthenticatorTests(unittest.TestCase):
    def test_custom_authenticator_and_challenge(self):
        alice = Principal(subject="alice", client_id="claude", scopes=("hexos:read",))
        challenge = b'Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource"'
        mw = lambda app: AuthMiddleware(app, FixedAuthenticator("oauth-token", alice), challenge=challenge)

        status, types, sent, _ = run(headers=bearer(TOKEN), middleware=mw)
        self.assertEqual((status, types), (401, []))
        self.assertIn((b"www-authenticate", challenge), sent[0]["headers"])

        status, _, _, scopes = run(headers=bearer("oauth-token"), middleware=mw)
        self.assertEqual(status, 200)
        self.assertEqual(scopes[0][PRINCIPAL_SCOPE_KEY], alice)

    def test_any_of_tries_in_order(self):
        alice = Principal(subject="alice")
        oauth = FixedAuthenticator("oauth-token", alice)
        combined = AnyOfAuthenticator([StaticTokenAuthenticator(TOKEN), oauth])
        mw = lambda app: AuthMiddleware(app, combined)

        _, _, _, scopes = run(headers=bearer(TOKEN), middleware=mw)
        self.assertEqual(scopes[0][PRINCIPAL_SCOPE_KEY].subject, "static-token")
        self.assertEqual(oauth.calls, 0)  # first match wins

        _, _, _, scopes = run(headers=bearer("oauth-token"), middleware=mw)
        self.assertEqual(scopes[0][PRINCIPAL_SCOPE_KEY], alice)

        self.assertEqual(run(headers=bearer("neither"), middleware=mw)[:2], (401, []))

    def test_any_of_with_generator_headers(self):
        # Headers are re-iterable for every authenticator even if given as a one-shot iterator.
        combined = AnyOfAuthenticator([FixedAuthenticator("a", Principal("x")), FixedAuthenticator("b", Principal("y"))])
        principal = asyncio.run(combined.authenticate(iter(bearer("b"))))
        self.assertEqual(principal, Principal("y"))

    def test_any_of_requires_one(self):
        with self.assertRaises(ValueError):
            AnyOfAuthenticator([])

    def test_authenticator_exception_fails_closed(self):
        mw = lambda app: AuthMiddleware(app, BrokenAuthenticator())
        self.assertEqual(run(headers=bearer(TOKEN), middleware=mw)[:2], (401, []))


class AuthenticatorFailureTests(unittest.TestCase):
    def test_any_of_skips_broken_authenticator(self):
        # A broken verifier listed first must not lock out a valid static token.
        combined = AnyOfAuthenticator([BrokenAuthenticator(), StaticTokenAuthenticator(TOKEN)])
        mw = lambda app: AuthMiddleware(app, combined)
        with self.assertLogs("hexos_mcp.auth", level="WARNING"):
            status, _, _, scopes = run(headers=bearer(TOKEN), middleware=mw)
        self.assertEqual(status, 200)
        self.assertEqual(scopes[0][PRINCIPAL_SCOPE_KEY].subject, "static-token")
        with self.assertLogs("hexos_mcp.auth", level="WARNING"):
            self.assertEqual(run(headers=bearer("wrong"), middleware=mw)[:2], (401, []))

    def test_failure_is_logged_without_secrets(self):
        class LeakyAuthenticator:
            async def authenticate(self, headers):
                raise RuntimeError(f"bad token {TOKEN}")

        mw = lambda app: AuthMiddleware(app, LeakyAuthenticator())
        with self.assertLogs("hexos_mcp.auth", level="WARNING") as logs:
            self.assertEqual(run(headers=bearer(TOKEN), middleware=mw)[:2], (401, []))
        output = "\n".join(logs.output)
        self.assertIn("LeakyAuthenticator", output)
        self.assertIn("RuntimeError", output)
        self.assertNotIn(TOKEN, output)
