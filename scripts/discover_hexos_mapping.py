#!/usr/bin/env python3
"""Dump the raw TrueNAS API data needed to map HexOS concepts onto TrueNAS.

Run once against your HexOS box, review the JSON file it writes, then share it.
See docs/mapping.md for what to look for.

Read-only: it only calls query/read methods. It reuses hexos-mcp's TrueNAS
client and its environment variables:

    TRUENAS_HOST (or TRUENAS_URL), TRUENAS_USERNAME,
    TRUENAS_API_KEY (or TRUENAS_API_KEY_FILE),
    TRUENAS_CERT_FINGERPRINT (or TRUENAS_CA_FILE)

MCP_AUTH_TOKEN is not needed. Usage:

    PYTHONPATH=src python3 scripts/discover_hexos_mapping.py [-o hexos-discovery.json]

Everything written passes through hexos-mcp's redact(). On top of that the
script replaces IP and MAC addresses, e-mail addresses, the box's hostname,
serial numbers, host IDs and GUIDs, and personal user names. It is best effort:
read the file before you share it.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as _dt
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Awaitable, Callable

try:
    from hexos_mcp.redact import redact
except ImportError:  # running from a checkout without installing
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
    from hexos_mcp.redact import redact

from hexos_mcp import __version__
from hexos_mcp.config import Config, ConfigError, _secret, build_truenas_url, normalize_fingerprint
from hexos_mcp.truenas import TrueNASCallable, TrueNASError

SCRIPT_VERSION = 1

# --------------------------------------------------------------------------- what to collect
#
# Each entry: a label, the method, and parameter variants to try in order. Option names differ
# between TrueNAS releases, so a variant that fails falls back to the next one. Every call is a
# query/read; nothing here changes the box.

Q = list[tuple[str, str, list[tuple[Any, ...]]]]

QUERIES: Q = [
    # (c) version / vendor
    ("system.info", "system.info", [()]),
    ("system.version", "system.version", [()]),
    ("system.product_type", "system.product_type", [()]),
    # TrueNAS reads /data/.vendor ("HexOS" on HexOS boxes). Private methods; may be refused.
    ("system.vendor.name", "system.vendor.name", [()]),
    ("system.vendor.is_vendored", "system.vendor.is_vendored", [()]),
    # (a) apps
    ("app.query", "app.query", [([], {"extra": {"retrieve_config": True}}), ()]),
    ("app.image.query", "app.image.query", [()]),
    # (b) folders
    ("pool.query", "pool.query", [()]),
    ("pool.dataset.query", "pool.dataset.query", [
        ([], {"extra": {"flat": True, "retrieve_children": False, "user_properties": True}}),
        ([], {"extra": {"user_properties": True}}),
        (),
    ]),
    ("sharing.smb.query", "sharing.smb.query", [()]),
    ("sharing.nfs.query", "sharing.nfs.query", [()]),
    ("pool.snapshottask.query", "pool.snapshottask.query", [()]),
    ("replication.query", "replication.query", [()]),
    # HexOS app snapshots: hexos-app-{appId}-{id}-{timestamp}, user properties hexos:* (HexOS docs)
    ("zfs.snapshot.query[hexos-app-]", "zfs.snapshot.query", [
        ([["snapshot_name", "^", "hexos-"]], {"extra": {"properties": [
            "hexos:purpose", "hexos:app", "hexos:snapshot_id", "hexos:path", "creation"]}}),
        ([["snapshot_name", "^", "hexos-"]], {"select": ["name", "dataset", "snapshot_name", "properties"]}),
        ([["snapshot_name", "^", "hexos-"]],),
    ]),
    # Users and keys HexOS creates (folder access users, "HexOS access keys").
    ("user.query", "user.query", [([["builtin", "=", False]],), ()]),
    ("group.query", "group.query", [([["builtin", "=", False]],), ()]),
    ("api_key.query", "api_key.query", [()]),
]

# Fields dropped from user/group/api-key records: personal, or credential-adjacent.
DROP_KEYS = {"full_name", "email", "sshpubkey", "unixhash", "smbhash", "nt_name", "sid", "keyhash", "key", "home"}

# Values under these keys are replaced, and the same strings are scrubbed everywhere else.
IDENTIFIER_KEYS = re.compile(r"(serial|^hostid$|^host_id$|uuid|guid|^lunid$|serial_lunid|^wwn$|system_serial)", re.I)
HOSTNAME_KEYS = re.compile(r"^(hostname|hostname_local|hostname_virtual|hostname_b|domain|domains|fqdn|netbiosname"
                           r"|netbiosname_local|netbiosalias|workgroup|server_name|servername)$", re.I)
# Strings under these keys are version-like ("25.04.2.6") and must not be mistaken for IPv4.
VERSION_KEYS = re.compile(r"(version|tag|train|release|image)", re.I)

# Hostnames/domains too generic to identify anyone. Replacing them everywhere would also wipe out
# the "hexos"/"truenas" markers this script looks for, so they are only replaced in their own field.
GENERIC_NAMES = {"truenas", "hexos", "nas", "localhost", "local", "lan", "home", "server", "workgroup"}

# Service users that TrueNAS or HexOS create; their names are not personal.
SERVICE_USERS = {"apps", "netdata", "docker", "nobody", "root", "admin", "truenas_admin", "www-data"}

_IPV4 = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_MAC = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:])")
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
KEEP_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1"}


def _looks_like_ipv6(s: str) -> bool:
    if s in KEEP_IPS:
        return False
    # Times ("10:00:00") also match the loose pattern: require "::" or a hex letter or 4+ colons.
    return "::" in s or bool(re.search(r"[A-Fa-f]", s)) or s.count(":") >= 4


class Sanitizer:
    """Second redaction pass, after hexos_mcp.redact.redact()."""

    def __init__(self) -> None:
        self.literals: dict[str, str] = {}  # sensitive string -> replacement
        self.user_aliases: dict[str, str] = {}

    # -- pass 1: learn sensitive literals (hostnames, serials) from keyed fields
    def _learn_hostname(self, value: str) -> None:
        if len(value) >= 4 and value.lower() not in GENERIC_NAMES:
            self.literals.setdefault(value, "[HOSTNAME]")

    def learn(self, obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(v, str) and IDENTIFIER_KEYS.search(str(k)) and len(v) >= 6:
                    self.literals.setdefault(v, "[SERIAL]")
                elif isinstance(v, str) and HOSTNAME_KEYS.match(str(k)):
                    self._learn_hostname(v)
                elif isinstance(v, list) and HOSTNAME_KEYS.match(str(k)):
                    for item in v:
                        if isinstance(item, str):
                            self._learn_hostname(item)
                self.learn(v)
        elif isinstance(obj, list):
            for v in obj:
                self.learn(v)

    def learn_users(self, users: Any) -> None:
        for u in users if isinstance(users, list) else []:
            name = u.get("username") if isinstance(u, dict) else None
            if isinstance(name, str) and name and not self._is_service_user(name):
                self.user_aliases.setdefault(name, f"user-{len(self.user_aliases) + 1}")

    @staticmethod
    def _is_service_user(name: str) -> bool:
        return name in SERVICE_USERS or "hexos" in name.lower() or name.startswith(("ix-", "ix_", "truenas"))

    # -- pass 2: rewrite
    def scrub_string(self, s: str, key: str = "") -> str:
        # Personal user names: exact matches only, so a user called "media" doesn't rewrite paths.
        if s in self.user_aliases:
            return self.user_aliases[s]
        for literal in sorted(self.literals, key=len, reverse=True):
            if literal in s:
                s = s.replace(literal, self.literals[literal])
        s = _EMAIL.sub("[EMAIL]", s)
        s = _MAC.sub("[MAC]", s)
        if not VERSION_KEYS.search(key):
            s = _IPV4.sub(lambda m: m.group(0) if m.group(0) in KEEP_IPS else "[IP]", s)
        s = _IPV6.sub(lambda m: "[IP]" if _looks_like_ipv6(m.group(0)) else m.group(0), s)
        return s

    def scrub(self, obj: Any, key: str = "") -> Any:
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                ks = str(k)
                if ks in DROP_KEYS:
                    continue
                if IDENTIFIER_KEYS.search(ks) and isinstance(v, (str, int)) and v not in ("", None):
                    out[k] = "[SERIAL]"
                elif HOSTNAME_KEYS.match(ks) and v not in ("", None, [], {}):
                    out[k] = "[HOSTNAME]"
                else:
                    out[self.scrub_string(ks) if isinstance(k, str) else k] = self.scrub(v, ks)
            return out
        if isinstance(obj, list):
            return [self.scrub(v, key) for v in obj]
        if isinstance(obj, str):
            return self.scrub_string(obj, key)
        return obj


# --------------------------------------------------------------------------- collection


async def _call_variants(client: TrueNASCallable, method: str, variants: list[tuple[Any, ...]]) -> dict[str, Any]:
    errors = []
    for params in variants:
        try:
            return {"params": list(params), "result": await client.call(method, *params)}
        except TrueNASError as e:
            errors.append({"params": list(params), "error": str(e)})
    return {"errors": errors}


async def collect(client: TrueNASCallable, queries: Q = QUERIES) -> dict[str, Any]:
    # Fail fast: if connecting or logging in fails, stop here. Each later call would try to log in
    # again, and TrueNAS locks out an account after 20 failed logins a minute.
    await client.call("system.info")
    raw: dict[str, Any] = {}
    for label, method, variants in queries:
        raw[label] = await _call_variants(client, method, variants)
    return raw


def _walk(obj: Any, path: str, visit: Callable[[str, Any, Any], None]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            visit(f"{path}.{k}", k, v)
            _walk(v, f"{path}.{k}", visit)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _walk(v, f"{path}[{i}]", visit)


def hexos_mentions(raw: dict[str, Any], limit: int = 500) -> list[dict[str, Any]]:
    """Every place where a key or a string value mentions HexOS - the quickest way to spot markers."""
    hits: list[dict[str, Any]] = []

    def visit(path: str, key: Any, value: Any) -> None:
        if len(hits) >= limit:
            return
        in_key = "hexos" in str(key).lower()
        in_value = isinstance(value, str) and "hexos" in value.lower()
        if in_key or in_value:
            shown = value if isinstance(value, (str, int, float, bool)) or value is None else type(value).__name__
            if isinstance(shown, str) and len(shown) > 300:
                shown = shown[:300] + "..."
            hits.append({"path": path, "value": shown})

    _walk(raw, "$", visit)
    return hits


def _result(raw: dict[str, Any], label: str) -> Any:
    return (raw.get(label) or {}).get("result")


def summarize(raw: dict[str, Any]) -> dict[str, Any]:
    """A compact view of the fields that answer (a)-(c). The raw data stays in the file too."""
    apps = _result(raw, "app.query") or []
    datasets = _result(raw, "pool.dataset.query") or []
    smb = _result(raw, "sharing.smb.query") or []
    smb_paths = {s.get("path"): s.get("name") for s in smb if isinstance(s, dict)}

    def flat(items: list[Any]) -> list[dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        stack = list(items)
        while stack:
            d = stack.pop(0)
            if isinstance(d, dict):
                out.setdefault(str(d.get("id") or d.get("name")), d)
                stack.extend(d.get("children") or [])
        return list(out.values())

    def prop(d: dict[str, Any], key: str) -> Any:
        v = d.get(key)
        return v.get("value", v.get("parsed")) if isinstance(v, dict) else v

    return {
        "apps": [
            {
                "name": a.get("name"),
                "state": a.get("state"),
                "custom_app": a.get("custom_app"),
                "migrated": a.get("migrated"),
                "metadata": {k: (a.get("metadata") or {}).get(k) for k in ("name", "train", "version", "title")},
                "human_version": a.get("human_version"),
                "images": sorted({c.get("image") for c in ((a.get("active_workloads") or {}).get("container_details") or [])
                                  if isinstance(c, dict) and c.get("image")}),
                "config_keys": sorted((a.get("config") or {}).keys()) if isinstance(a.get("config"), dict) else None,
            }
            for a in apps if isinstance(a, dict)
        ],
        "datasets": [
            {
                "name": d.get("id") or d.get("name"),
                "mountpoint": d.get("mountpoint"),
                "smb_share": smb_paths.get(d.get("mountpoint")),
                "encrypted": d.get("encrypted"),
                "comments": prop(d, "comments"),
                "user_properties": d.get("user_properties") or None,
            }
            for d in flat(datasets)
        ],
        "smb_shares": [
            {k: s.get(k) for k in ("name", "path", "enabled", "purpose", "comment", "ro", "browsable", "timemachine")}
            for s in smb if isinstance(s, dict)
        ],
        "vendor": {
            "name": _result(raw, "system.vendor.name"),
            "is_vendored": _result(raw, "system.vendor.is_vendored"),
        },
        "versions": {
            "system.version": _result(raw, "system.version"),
            "system.info.version": (_result(raw, "system.info") or {}).get("version"),
        },
        "failed_calls": sorted(k for k, v in raw.items() if "errors" in v),
    }


def sanitize(raw: dict[str, Any]) -> dict[str, Any]:
    """redact() first, then strip identifiers. Applied to everything written."""
    # Per call: the labels themselves (e.g. "api_key.query") would trip redact()'s secret-key check.
    redacted = {label: redact(entry) for label, entry in raw.items()}
    s = Sanitizer()
    s.learn(redacted)
    s.learn_users(_result(redacted, "user.query"))
    s.learn_users(_result(redacted, "api_key.query"))
    return s.scrub(redacted)


def build_report(raw: dict[str, Any]) -> dict[str, Any]:
    clean = sanitize(raw)
    return {
        "about": {
            "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "script_version": SCRIPT_VERSION,
            "hexos_mcp_version": __version__,
            "note": "Secrets, IPs, MACs, e-mails, the hostname, serials and personal user names were replaced "
                    "(best effort). Review before sharing; folder, share and app names are kept.",
        },
        "summary": summarize(clean),
        "hexos_mentions": hexos_mentions(clean),
        "raw": clean,
    }


# --------------------------------------------------------------------------- entry point


def load_discovery_config(env: dict[str, str] | None = None) -> Config:
    """Like hexos_mcp.config.load_config, minus the MCP-only settings."""
    env = dict(os.environ if env is None else env)
    username = (env.get("TRUENAS_USERNAME") or "").strip()
    if not username:
        raise ConfigError("TRUENAS_USERNAME is required (the user the API key belongs to)")
    api_key = _secret(env, "TRUENAS_API_KEY")
    if not api_key:
        raise ConfigError("TRUENAS_API_KEY (or TRUENAS_API_KEY_FILE) is required")
    fp = env.get("TRUENAS_CERT_FINGERPRINT")
    ca_file = env.get("TRUENAS_CA_FILE") or None
    if fp and ca_file:
        raise ConfigError("Set only one of TRUENAS_CERT_FINGERPRINT and TRUENAS_CA_FILE")
    return Config(
        truenas_url=build_truenas_url(env),
        truenas_username=username,
        truenas_api_key=api_key,
        mcp_auth_token="",  # not used by this script
        cert_fingerprint=normalize_fingerprint(fp) if fp else None,
        ca_file=ca_file,
        timeout=float(env.get("TRUENAS_TIMEOUT", "60")),
    )


async def run(output: Path, client_factory: Callable[[Config], Any] | None = None) -> dict[str, Any]:
    config = load_discovery_config()
    if client_factory is None:
        from hexos_mcp.truenas import TrueNASClient
        client_factory = TrueNASClient
    client = client_factory(config)
    try:
        raw = await collect(client)
    finally:
        close: Callable[[], Awaitable[None]] | None = getattr(client, "close", None)
        if close:
            await close()
    report = build_report(raw)
    output.write_text(json.dumps(report, indent=2, sort_keys=False, default=str) + "\n")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("-o", "--output", type=Path, default=Path("hexos-discovery.json"),
                        help="where to write the JSON report (default: %(default)s)")
    args = parser.parse_args(argv)
    try:
        report = asyncio.run(run(args.output))
    except (ConfigError, TrueNASError) as e:
        print(f"discover_hexos_mapping: {e}", file=sys.stderr)
        return 2
    failed = report["summary"]["failed_calls"]
    print(f"Wrote {args.output} ({args.output.stat().st_size // 1024} KiB).")
    if failed:
        print(f"Calls that failed (often a missing role on a read-only user; fine): {', '.join(failed)}")
    print("Review the file before sharing it. It should not contain secrets, IPs or serials; "
          "folder, share and app names are kept.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
