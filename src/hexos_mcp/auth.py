"""Client authentication as plain ASGI middleware (no framework dependency).

The middleware (``AuthMiddleware``) handles the HTTP plumbing: the open health
check, the 401 challenge, and passing lifespan scopes through. Deciding whether
a request is allowed is the job of an ``Authenticator``. Today the only one is
``StaticTokenAuthenticator`` (one shared bearer token). See ``docs/auth.md``
for why, and for how an OAuth token verifier would plug in here later.
"""

from __future__ import annotations

import hmac
import json
import logging
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Iterable, Protocol, Sequence

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]
Headers = Iterable[tuple[bytes, bytes]]

HEALTH_PATH = "/healthz"
DEFAULT_CHALLENGE = b'Bearer realm="hexos-mcp"'
# Where the authenticated principal is stored in the ASGI scope for downstream code.
PRINCIPAL_SCOPE_KEY = "hexos_mcp.principal"

log = logging.getLogger(__name__)


def _log_authenticator_failure(authenticator: object, exc: BaseException) -> None:
    # Only class names: never headers, credentials or exception messages, which may echo them.
    log.warning(
        "Authenticator %s raised %s; treating it as not accepting the request",
        type(authenticator).__name__,
        type(exc).__name__,
    )


@dataclass(frozen=True)
class Principal:
    """Who a request was authenticated as.

    The fields mirror the ``mcp`` SDK's ``AccessToken`` (``client_id``, ``scopes``,
    ``subject``) so that an OAuth token verifier can be adapted without changing
    the middleware.
    """

    subject: str
    client_id: str | None = None
    scopes: tuple[str, ...] = ()


class Authenticator(Protocol):
    """Decides whether a request is authenticated, from its headers alone.

    Return a ``Principal`` to allow the request, or ``None`` to answer 401.
    Implementations should return ``None`` for bad input rather than raise;
    the middleware treats an exception as a rejection.
    """

    async def authenticate(self, headers: Headers) -> Principal | None: ...


def bearer_credential(headers: Headers) -> bytes | None:
    """Return the credential from the first ``Authorization`` header if it is ``Bearer <credential>``.

    Returns ``None`` when the header is missing, uses another scheme, or is empty.
    """
    for name, value in headers:
        if name.lower() == b"authorization":
            scheme, _, credential = value.partition(b" ")
            credential = credential.strip()
            if scheme.lower() == b"bearer" and credential:
                return credential
            return None
    return None


class StaticTokenAuthenticator:
    """One shared bearer token, compared in constant time.

    Every client that knows the token is the same principal (``subject="static-token"``);
    there is no per-user identity.
    """

    SUBJECT = "static-token"

    def __init__(self, token: str):
        if not token:
            raise ValueError("token must not be empty")
        self._token = token.encode()

    async def authenticate(self, headers: Headers) -> Principal | None:
        credential = bearer_credential(headers)
        if credential is None:
            return None
        if hmac.compare_digest(credential, self._token):
            return Principal(subject=self.SUBJECT)
        return None


class AnyOfAuthenticator:
    """Accept a request if any of several authenticators accepts it, tried in order.

    Meant for running a second mechanism next to the static token during a migration.
    An authenticator that raises counts as not accepting; the next one is still tried,
    so a broken verifier cannot lock out a valid static token.
    """

    def __init__(self, authenticators: Sequence[Authenticator]):
        if not authenticators:
            raise ValueError("at least one authenticator is required")
        self._authenticators = tuple(authenticators)

    async def authenticate(self, headers: Headers) -> Principal | None:
        headers = list(headers)  # may be iterated more than once
        for authenticator in self._authenticators:
            try:
                principal = await authenticator.authenticate(headers)
            except Exception as exc:
                _log_authenticator_failure(authenticator, exc)
                continue
            if principal is not None:
                return principal
        return None


class AuthMiddleware:
    """Reject every HTTP request that the ``Authenticator`` does not accept.

    ``/healthz`` is answered directly (no auth, no TrueNAS access) for container
    health checks. Lifespan and other non-HTTP scopes pass through. On success the
    ``Principal`` is stored in the scope under ``PRINCIPAL_SCOPE_KEY``.

    ``challenge`` is the ``WWW-Authenticate`` value sent with a 401. An OAuth setup
    would put its ``resource_metadata="..."`` pointer here.
    """

    def __init__(self, app: ASGIApp, authenticator: Authenticator, challenge: bytes = DEFAULT_CHALLENGE):
        self.app = app
        self.authenticator = authenticator
        self._challenge = challenge

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if scope.get("path") == HEALTH_PATH:
            await _respond(send, 200, {"status": "ok"})
            return
        try:
            principal = await self.authenticator.authenticate(scope.get("headers") or [])
        except Exception as exc:  # a broken authenticator must fail closed, not open
            _log_authenticator_failure(self.authenticator, exc)
            principal = None
        if principal is None:
            await _respond(send, 401, {"error": "unauthorized"}, [(b"www-authenticate", self._challenge)])
            return
        await self.app({**scope, PRINCIPAL_SCOPE_KEY: principal}, receive, send)


class BearerAuthMiddleware(AuthMiddleware):
    """``AuthMiddleware`` with a single static bearer token (the original API)."""

    def __init__(self, app: ASGIApp, token: str):
        super().__init__(app, StaticTokenAuthenticator(token))


async def _respond(send: Send, status: int, body: dict[str, Any], headers: list[tuple[bytes, bytes]] | None = None) -> None:
    payload = json.dumps(body).encode()
    await send({
        "type": "http.response.start",
        "status": status,
        "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode())]
        + (headers or []),
    })
    await send({"type": "http.response.body", "body": payload})
