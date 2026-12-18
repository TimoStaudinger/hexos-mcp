"""Minimal async JSON-RPC 2.0 client for the TrueNAS WebSocket API.

Written from the public API docs (https://api.truenas.com/) rather than on top
of the official ``truenas_api_client`` (LGPL-3.0, synchronous). It keeps one
persistent, authenticated connection, because TrueNAS rate-limits logins
(20 auth attempts per 60 s, then a 10-minute cooldown).

TLS: either normal CA verification (system store or ``TRUENAS_CA_FILE``) or
SHA-256 certificate pinning for TrueNAS's default self-signed certificate.
Verification is never silently disabled: with pinning, the peer certificate is
checked *before* any credential is sent.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import itertools
import json
import logging
import ssl
import time
from typing import Any, Protocol

from .config import Config

log = logging.getLogger(__name__)


class TrueNASError(RuntimeError):
    """An error talking to TrueNAS. Messages are safe to show to the model."""


class TrueNASConnectionError(TrueNASError):
    """Connecting or logging in failed, or the connection dropped and couldn't be re-established.

    Unlike a failed method call, retrying right away is pointless and may count against TrueNAS's
    login rate limit.
    """


class TrueNASLoginError(TrueNASConnectionError):
    """TrueNAS rejected the login. Retrying immediately would count against its login rate limit."""


# After a rejected login, don't try again for this long. TrueNAS allows 20 auth attempts a minute
# and then locks out for 10 minutes; without this, every tool call would be one more attempt.
LOGIN_RETRY_SECONDS = 60.0


class TrueNASCallable(Protocol):
    async def call(self, method: str, *params: Any) -> Any: ...


def certificate_matches(der_cert: bytes | None, expected_fingerprint: str) -> bool:
    if not der_cert:
        return False
    actual = hashlib.sha256(der_cert).hexdigest()
    return hmac.compare_digest(actual, expected_fingerprint)


def build_ssl_context(config: Config) -> ssl.SSLContext:
    if config.cert_fingerprint:
        # Chain/hostname checks are replaced by the explicit fingerprint check
        # in TrueNASClient._connect, which runs before login.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx
    return ssl.create_default_context(cafile=config.ca_file)


class TrueNASClient:
    def __init__(self, config: Config):
        self._config = config
        self._ws: Any = None
        self._lock = asyncio.Lock()
        self._ids = itertools.count(1)
        self._login_retry_at = 0.0  # time.monotonic() before which no new login is attempted

    async def _connect(self) -> None:
        try:
            from websockets.asyncio.client import connect
        except ImportError as e:  # pragma: no cover - dependency is declared
            raise TrueNASError("websockets>=13 is required") from e

        cfg = self._config
        try:
            ws = await asyncio.wait_for(
                connect(
                    cfg.truenas_url,
                    ssl=build_ssl_context(cfg),
                    max_size=64 * 1024 * 1024,
                    open_timeout=cfg.timeout,
                ),
                timeout=cfg.timeout + 5,
            )
        except ssl.SSLCertVerificationError as e:
            raise TrueNASConnectionError(
                f"TLS verification failed ({e.verify_message}). TrueNAS uses a self-signed "
                "certificate by default: set TRUENAS_CERT_FINGERPRINT to pin it, or TRUENAS_CA_FILE."
            ) from None
        except (OSError, asyncio.TimeoutError) as e:
            # The full error (with the box's address) goes to the log only; tool results reach the model.
            log.warning("Cannot connect to TrueNAS at %s: %s", cfg.truenas_url, e)
            reason = getattr(e, "strerror", None) or type(e).__name__
            raise TrueNASConnectionError(
                f"Cannot connect to TrueNAS ({reason}). Check TRUENAS_HOST and that the box is up; "
                "details are in the hexos-mcp log."
            ) from None

        if cfg.cert_fingerprint:
            ssl_obj = ws.transport.get_extra_info("ssl_object")
            der = ssl_obj.getpeercert(binary_form=True) if ssl_obj else None
            if not certificate_matches(der, cfg.cert_fingerprint):
                await ws.close()
                raise TrueNASConnectionError(
                    "TrueNAS certificate does not match TRUENAS_CERT_FINGERPRINT - refusing to send credentials"
                )

        self._ws = ws
        try:
            result = await self._raw_call(
                "auth.login_ex",
                {
                    "mechanism": "API_KEY_PLAIN",
                    "username": cfg.truenas_username,
                    "api_key": cfg.truenas_api_key,
                },
            )
        except Exception as e:
            await self._reset()
            raise TrueNASLoginError(f"TrueNAS login failed: {e}") from None
        response_type = (result or {}).get("response_type") if isinstance(result, dict) else None
        if response_type != "SUCCESS":
            await self._reset()
            raise TrueNASLoginError(
                f"TrueNAS login failed (response_type={response_type!r}). Check TRUENAS_USERNAME / "
                "TRUENAS_API_KEY. Note: TrueNAS rate-limits failed logins."
            )
        log.info("Connected to TrueNAS as %s", cfg.truenas_username)

    async def _reset(self) -> None:
        ws, self._ws = self._ws, None
        if ws is not None:
            try:
                await ws.close()
            except Exception:
                pass

    async def _raw_call(self, method: str, *params: Any) -> Any:
        req_id = next(self._ids)
        await self._ws.send(
            json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": list(params)})
        )
        while True:
            raw = await asyncio.wait_for(self._ws.recv(), timeout=self._config.timeout)
            msg = json.loads(raw)
            if msg.get("id") != req_id:
                continue  # notifications (e.g. collection_update) or stale replies
            if "error" in msg and msg["error"] is not None:
                err = msg["error"]
                data = err.get("data") or {}
                reason = data.get("reason") if isinstance(data, dict) else None
                raise TrueNASError(f"{method} failed: {reason or err.get('message') or err}")
            return msg.get("result")

    async def call(self, method: str, *params: Any) -> Any:
        """Call a TrueNAS API method, (re)connecting and logging in as needed."""
        async with self._lock:
            for attempt in (1, 2):
                if self._ws is None:
                    wait = self._login_retry_at - time.monotonic()
                    if wait > 0:
                        raise TrueNASLoginError(
                            f"TrueNAS rejected the last login; not retrying for another {wait:.0f}s "
                            "to stay under its login rate limit. Check TRUENAS_USERNAME / TRUENAS_API_KEY."
                        )
                    try:
                        await self._connect()
                    except TrueNASLoginError:
                        self._login_retry_at = time.monotonic() + LOGIN_RETRY_SECONDS
                        raise
                try:
                    return await self._raw_call(method, *params)
                except TrueNASError:
                    raise  # an error reply from TrueNAS; the connection is fine
                except Exception as e:
                    # Connection dropped (box rebooted, idle timeout...). Retry once
                    # on a fresh connection; all our calls are read-only.
                    await self._reset()
                    if attempt == 2:
                        raise TrueNASConnectionError(f"{method} failed: connection error ({e})") from None
                    log.info("TrueNAS connection lost (%s); reconnecting", e)

    async def close(self) -> None:
        async with self._lock:
            await self._reset()
