"""Server-side, best-effort redaction of secrets before data reaches the model.

Three layers:
1. Structured: any mapping key that looks secret has its value replaced. So does
   the value of a ``{name, value}`` record (TrueNAS/iX app ``envs``,
   ``additional_envs``, ``environment`` lists, labels) whose name looks secret.
2. Compose-style env entries (``KEY=value`` strings, ``KEY: value`` lines) with
   secret-looking keys.
3. Value patterns: auth headers, credentials in URLs, well-known token formats.

This is a safety net, not a guarantee. Use a read-only TrueNAS user too.
"""

from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

_SECRET_KEY_RE = re.compile(
    r"(pass(word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key"
    r"|client[_-]?secret|credential|auth(orization)?|cookie|session[_-]?key|signing[_-]?key"
    r"|encryption[_-]?key|license[_-]?key|dsn|connection[_-]?string|webhook|salt|bearer"
    # Claim tokens, e.g. PLEX_CLAIM (a short-lived token that links a server to an account).
    r"|claim)",
    re.IGNORECASE,
)

# Keys that contain a trigger word but are not secrets themselves.
_SAFE_KEYS = {
    "password_disabled", "token_type", "auth_method", "authentication_method",
    "auth_mechanism", "secret_name", "has_password", "password_set",
}

# KEY=value or KEY: value, where KEY looks secret. Value runs to end of line.
_KV_LINE_RE = re.compile(
    r"""(?P<prefix>(?:^|[\s,{(\[-])["']?(?P<key>[A-Za-z0-9_.\-]+)["']?\s*(?:=|:\s)\s*)(?P<value>[^\n]+)""",
    re.MULTILINE,
)

_VALUE_PATTERNS = [
    # Authorization header values, e.g. "Api-Token xyz", "Bearer xyz", "Basic xyz"
    (re.compile(r"(?i)\b(bearer|basic|api-token|token)(\s+)[A-Za-z0-9._~+/=\-]{8,}"), r"\1\2" + REDACTED),
    # Credentials in URLs: scheme://user:pass@host
    (re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://[^/\s:@]+:)[^@\s/]+@"), r"\1" + REDACTED + "@"),
    # Dynatrace tokens (dt0c01.*, dt0s16.*, ...)
    (re.compile(r"\bdt0[a-z]\d{2}\.[A-Za-z0-9._\-]+"), REDACTED),
    # GitHub, GitLab, Slack, OpenAI/Anthropic-style, AWS access key ids
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_\-]{20,}"
                r"|xox[abprs]-[A-Za-z0-9\-]{10,}|sk-[A-Za-z0-9_\-]{20,}|AKIA[0-9A-Z]{16})\b"), REDACTED),
    # JWTs
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), REDACTED),
    # PEM private keys
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL), REDACTED),
]


# "KEY", "PSK", "HMAC" and "JWT" as a separate word of a longer name: APP_KEY, NETBIRD_SETUP_KEY,
# MASTER_KEY, WG_PSK, HMAC_SECRET, KEY_FILE. Not inside a word (KEYCLOAK_URL, keyboard, monkey),
# and not a bare "key", which labels and settings records use as a plain field name.
_SECRET_WORD_RE = re.compile(r"(^|[_\-.])(keys?|psk|hmac|jwt)([_\-.]|$)", re.IGNORECASE)


def is_secret_key(key: str) -> bool:
    k = key.strip().lower()
    if k in _SAFE_KEYS:
        return False
    if _SECRET_KEY_RE.search(k):
        return True
    return k not in ("key", "keys") and bool(_SECRET_WORD_RE.search(k))


# A record like {"name": "DB_PASSWORD", "value": "..."}: the field naming the entry, and the fields
# holding its value. TrueNAS/iX app env vars and labels are stored this way.
_RECORD_NAME_FIELDS = ("name", "key", "variable", "env", "envvar")
_RECORD_VALUE_FIELDS = {"value", "values", "default", "rawvalue"}


def _secret_record(d: dict[Any, Any]) -> bool:
    return any(isinstance(d.get(f), str) and is_secret_key(d[f]) for f in _RECORD_NAME_FIELDS)


def _hide(v: Any) -> Any:
    """Hide a secret's value: scalars become REDACTED, containers keep their shape."""
    if v in (None, "", [], {}, False, True):
        return v
    return redact_all(v) if isinstance(v, (dict, list)) else REDACTED


def redact_string(value: str) -> str:
    def _kv(m: re.Match[str]) -> str:
        if is_secret_key(m.group("key")) and m.group("value").strip() not in ("", REDACTED):
            return m.group("prefix") + REDACTED
        return m.group(0)

    out = _KV_LINE_RE.sub(_kv, value)
    for pattern, repl in _VALUE_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def redact(obj: Any) -> Any:
    """Return a redacted deep copy of ``obj`` (dicts, lists, strings, scalars)."""
    if isinstance(obj, dict):
        result = {}
        secret_record = _secret_record(obj)
        for k, v in obj.items():
            if isinstance(k, str) and (is_secret_key(k) or (secret_record and k in _RECORD_VALUE_FIELDS)):
                # Keep structure visible for nested objects, hide scalar values.
                result[k] = _hide(v)
            else:
                result[k] = redact(v)
        return result
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    if isinstance(obj, str):
        return redact_string(obj)
    return obj


def redact_all(obj: Any) -> Any:
    """Keep keys/shape, replace every scalar leaf."""
    if isinstance(obj, dict):
        return {k: redact_all(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_all(v) for v in obj]
    return REDACTED if obj not in (None, "") else obj
