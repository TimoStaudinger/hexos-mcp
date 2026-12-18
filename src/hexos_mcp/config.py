"""Configuration from environment variables.

Secrets can be given directly (``FOO``) or as a path to a file (``FOO_FILE``),
which is the better choice when the value would otherwise show up in a
container UI.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

MIN_AUTH_TOKEN_LENGTH = 32


class ConfigError(ValueError):
    """Raised when the environment does not describe a usable configuration."""


@dataclass(frozen=True)
class Config:
    truenas_url: str
    truenas_username: str
    truenas_api_key: str
    mcp_auth_token: str
    cert_fingerprint: str | None = None  # normalised: lowercase hex, no colons
    ca_file: str | None = None
    host: str = "0.0.0.0"
    port: int = 8765
    timeout: float = 30.0

    def __repr__(self) -> str:  # never leak secrets into logs
        return (
            f"Config(truenas_url={self.truenas_url!r}, truenas_username={self.truenas_username!r}, "
            f"cert_fingerprint={'set' if self.cert_fingerprint else 'unset'}, "
            f"ca_file={self.ca_file!r}, host={self.host!r}, port={self.port})"
        )


def normalize_fingerprint(value: str) -> str:
    """Accept ``AA:BB:...`` / ``aabb...`` / ``sha256:...`` and return bare lowercase hex."""
    v = value.strip().lower()
    if v.startswith("sha256:"):
        v = v[len("sha256:"):]
    v = v.replace(":", "").replace(" ", "")
    if not re.fullmatch(r"[0-9a-f]{64}", v):
        raise ConfigError(
            "TRUENAS_CERT_FINGERPRINT must be a SHA-256 fingerprint (64 hex digits, colons optional)"
        )
    return v


def _secret(env: Mapping[str, str], name: str) -> str | None:
    direct = env.get(name)
    path = env.get(f"{name}_FILE")
    if direct and path:
        raise ConfigError(f"Set only one of {name} and {name}_FILE")
    if path:
        try:
            return Path(path).read_text().strip()
        except OSError as e:
            raise ConfigError(f"Cannot read {name}_FILE: {e.strerror}") from None
    return direct.strip() if direct else None


def build_truenas_url(env: Mapping[str, str]) -> str:
    url = env.get("TRUENAS_URL")
    host = env.get("TRUENAS_HOST")
    if url and host:
        raise ConfigError("Set only one of TRUENAS_URL and TRUENAS_HOST")
    if host:
        url = f"wss://{host.strip().rstrip('/')}/api/current"
    if not url:
        raise ConfigError("TRUENAS_HOST (or TRUENAS_URL) is required")
    url = url.strip()
    if url.startswith("ws://"):
        # API_KEY_PLAIN login sends the raw key; only TLS protects it.
        raise ConfigError("Refusing plain ws:// - the API key must only travel over wss://")
    if not url.startswith("wss://"):
        raise ConfigError("TRUENAS_URL must start with wss://")
    return url


def load_config(env: Mapping[str, str] | None = None) -> Config:
    env = os.environ if env is None else env

    username = (env.get("TRUENAS_USERNAME") or "").strip()
    if not username:
        raise ConfigError("TRUENAS_USERNAME is required (the user the API key belongs to)")

    api_key = _secret(env, "TRUENAS_API_KEY")
    if not api_key:
        raise ConfigError("TRUENAS_API_KEY (or TRUENAS_API_KEY_FILE) is required")

    token = _secret(env, "MCP_AUTH_TOKEN")
    if not token:
        raise ConfigError(
            "MCP_AUTH_TOKEN (or MCP_AUTH_TOKEN_FILE) is required - the server never runs unauthenticated"
        )
    if len(token) < MIN_AUTH_TOKEN_LENGTH:
        raise ConfigError(
            f"MCP_AUTH_TOKEN must be at least {MIN_AUTH_TOKEN_LENGTH} characters "
            "(e.g. `openssl rand -hex 32`)"
        )

    fp = env.get("TRUENAS_CERT_FINGERPRINT")
    ca_file = env.get("TRUENAS_CA_FILE") or None
    if fp and ca_file:
        raise ConfigError("Set only one of TRUENAS_CERT_FINGERPRINT and TRUENAS_CA_FILE")

    try:
        port = int(env.get("MCP_PORT", "8765"))
        timeout = float(env.get("TRUENAS_TIMEOUT", "30"))
    except ValueError as e:
        raise ConfigError(f"Invalid number: {e}") from None

    return Config(
        truenas_url=build_truenas_url(env),
        truenas_username=username,
        truenas_api_key=api_key,
        mcp_auth_token=token,
        cert_fingerprint=normalize_fingerprint(fp) if fp else None,
        ca_file=ca_file,
        host=env.get("MCP_HOST", "0.0.0.0"),
        port=port,
        timeout=timeout,
    )
