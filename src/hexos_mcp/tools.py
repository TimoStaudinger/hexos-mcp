"""Tool implementations, independent of the MCP transport.

Each function takes anything with ``async call(method, *params)`` so it can be
unit-tested against a fake. Method names follow the TrueNAS 25.04 API docs;
some (marked VERIFY) were not confirmed against a live box yet.
"""

from __future__ import annotations

from typing import Any

import yaml

from . import hexos
from .redact import redact, redact_string
from .truenas import TrueNASCallable, TrueNASError

STORAGE_ALERT_HINTS = ("pool", "disk", "smart", "scrub", "zfs", "volume", "snapshot", "quota")


async def _optional(client: TrueNASCallable, errors: dict[str, str], method: str, *params: Any) -> Any:
    """Call a method whose failure shouldn't sink the whole tool."""
    try:
        return await client.call(method, *params)
    except TrueNASError as e:
        errors[method] = str(e)
        return None


def _parsed(value: Any) -> Any:
    """TrueNAS dataset properties look like {"parsed": ..., "value": ...}."""
    if isinstance(value, dict) and "parsed" in value:
        return value["parsed"]
    return value


def _containers(app: dict[str, Any]) -> list[dict[str, Any]]:
    workloads = app.get("active_workloads") or {}
    return list(workloads.get("container_details") or app.get("container_details") or [])


def _images(app: dict[str, Any]) -> list[str]:
    return hexos.app_images(app)


def _summarize_alert(alert: dict[str, Any]) -> dict[str, Any]:
    return {
        "level": alert.get("level"),
        "class": alert.get("klass"),
        "message": redact_string(str(alert.get("formatted") or alert.get("text") or "")),
        "since": alert.get("datetime"),
    }


def _active_alerts(alerts: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    return [_summarize_alert(a) for a in alerts or [] if not a.get("dismissed")]


# --------------------------------------------------------------------------- apps


async def list_apps(client: TrueNASCallable) -> dict[str, Any]:
    apps = await client.call("app.query") or []
    return {
        "count": len(apps),
        "apps": [
            {
                "name": a.get("name"),
                "state": a.get("state"),
                "version": a.get("human_version") or a.get("version"),
                "images": _images(a),
                "upgrade_available": a.get("upgrade_available"),
                "image_updates_available": a.get("image_updates_available"),
                "portals": redact(a.get("portals") or {}),
                **hexos.app_management(a),
            }
            for a in sorted(apps, key=lambda a: str(a.get("name")))
        ],
    }


def _redact_app_config(config: Any) -> Any:
    """Redact an app config, turning embedded compose YAML into structured data first."""
    if not isinstance(config, dict):
        return redact(config)
    config = dict(config)
    compose_str = config.pop("custom_compose_config_string", None)
    if isinstance(compose_str, str) and compose_str.strip():
        try:
            parsed = yaml.safe_load(compose_str)
        except yaml.YAMLError:
            parsed = None
        if isinstance(parsed, dict):
            config.setdefault("custom_compose_config", parsed)
        else:
            # Text-only redaction misses secrets in some YAML forms (block scalars,
            # inline maps), so never return compose we couldn't parse.
            config["custom_compose_config_string"] = (
                "[DROPPED: compose YAML could not be parsed, so it can't be redacted safely]"
            )
    return redact(config)


async def app_details(client: TrueNASCallable, name: str) -> dict[str, Any]:
    name = name.strip()
    if not name:
        raise TrueNASError("App name is required")
    errors: dict[str, str] = {}
    apps = await client.call("app.query", [["name", "=", name]], {"extra": {"retrieve_config": True}})
    if not apps:
        known = await _optional(client, errors, "app.query", [], {"select": ["name"]})
        names = sorted(a.get("name") for a in known or [] if a.get("name"))
        raise TrueNASError(f"No app named {name!r}. Installed apps: {', '.join(names) or 'none'}")
    app = apps[0]

    config = app.get("config")
    if config is None:
        config = await _optional(client, errors, "app.config", name)

    containers = [
        {
            "service": c.get("service_name"),
            "image": c.get("image"),
            "state": c.get("state"),
            "ports": c.get("port_config"),
            "mounts": [
                {
                    "source": m.get("source"),
                    "destination": m.get("destination"),
                    "mode": m.get("mode"),
                    "type": m.get("type"),
                }
                for m in c.get("volume_mounts") or []
            ],
        }
        for c in _containers(app)
    ]

    result: dict[str, Any] = {
        "name": app.get("name"),
        "state": app.get("state"),
        "version": app.get("human_version") or app.get("version"),
        "upgrade_available": app.get("upgrade_available"),
        **hexos.app_management(app),
        "metadata": redact(app.get("metadata") or {}),
        "containers": containers,
        "used_ports": (app.get("active_workloads") or {}).get("used_ports"),
        "portals": redact(app.get("portals") or {}),
        "notes": redact_string(app["notes"]) if isinstance(app.get("notes"), str) else None,
        "config": _redact_app_config(config),
        "redaction": "Secret-looking values were replaced with [REDACTED] by the server (best effort).",
        "not_available": (
            "Container logs and the contents of files inside mounted volumes (e.g. a config file the "
            "app reads) are not returned by this tool."
        ),
    }
    if errors:
        result["partial_errors"] = errors
    return result


# ------------------------------------------------------------------------ system


async def system_overview(client: TrueNASCallable) -> dict[str, Any]:
    errors: dict[str, str] = {}
    info = await client.call("system.info") or {}
    pools = await _optional(client, errors, "pool.query")  # VERIFY
    alerts = await _optional(client, errors, "alert.list")
    apps = await _optional(
        client, errors, "app.query", [],
        {"select": ["name", "state", "custom_app", "human_version", "version", "metadata", "active_workloads"]},
    )

    app_states: dict[str, int] = {}
    for a in apps or []:
        app_states[str(a.get("state"))] = app_states.get(str(a.get("state")), 0) + 1

    result: dict[str, Any] = {
        "hostname": info.get("hostname"),
        "truenas_version": info.get("version"),
        "hexos_version": hexos.hexos_version(info),
        "hexos_app": hexos.hexos_app_summary(apps),
        "uptime_seconds": info.get("uptime_seconds"),
        "model": info.get("model"),
        "cores": info.get("cores"),
        "memory_bytes": info.get("physmem"),
        "timezone": info.get("timezone"),
        "pools": [
            {
                "name": p.get("name"),
                "status": p.get("status"),
                "healthy": p.get("healthy"),
                "size_bytes": p.get("size"),
                "allocated_bytes": p.get("allocated"),
                "free_bytes": p.get("free"),
                "used_percent": round(100 * p["allocated"] / p["size"], 1)
                if p.get("size") and p.get("allocated") is not None
                else None,
            }
            for p in pools or []
        ],
        "active_alerts": _active_alerts(alerts),
        "apps_by_state": app_states,
    }
    if errors:
        result["partial_errors"] = errors
    return result


# ----------------------------------------------------------------------- storage


def _vdev_errors(node: Any, path: str = "") -> list[dict[str, Any]]:
    """Walk a pool topology and report devices with non-zero error counters or bad status."""
    found: list[dict[str, Any]] = []
    if isinstance(node, list):
        for n in node:
            found.extend(_vdev_errors(n, path))
    elif isinstance(node, dict):
        stats = node.get("stats") or {}
        counts = {k: stats.get(f"{k}_errors", 0) or 0 for k in ("read", "write", "checksum")}
        status = node.get("status")
        if node.get("type") and (any(counts.values()) or status not in (None, "ONLINE")):
            found.append({
                "device": node.get("disk") or node.get("name"),
                "type": node.get("type"),
                "status": status,
                **counts,
            })
        for child in node.get("children") or []:
            found.extend(_vdev_errors(child, path))
        for key in ("data", "cache", "log", "spare", "special", "dedup"):
            if key in node:
                found.extend(_vdev_errors(node[key], path))
    return found


async def storage_health(client: TrueNASCallable) -> dict[str, Any]:
    errors: dict[str, str] = {}
    pools = await client.call("pool.query") or []  # VERIFY against live box
    disks = await _optional(client, errors, "disk.query")  # VERIFY
    scrubs = await _optional(client, errors, "pool.scrub.query")
    alerts = await _optional(client, errors, "alert.list")

    scrub_by_pool = {s.get("pool_name") or s.get("pool"): s for s in scrubs or []}
    result: dict[str, Any] = {
        "pools": [
            {
                "name": p.get("name"),
                "status": p.get("status"),
                "healthy": p.get("healthy"),
                "warning": p.get("warning"),
                "status_detail": p.get("status_detail"),
                "size_bytes": p.get("size"),
                "allocated_bytes": p.get("allocated"),
                "free_bytes": p.get("free"),
                "last_scan": {
                    k: (p.get("scan") or {}).get(k)
                    for k in ("function", "state", "start_time", "end_time", "errors", "percentage")
                }
                if p.get("scan")
                else None,
                "scrub_schedule": {
                    k: scrub_by_pool[p.get("name")].get(k) for k in ("enabled", "schedule", "threshold")
                }
                if p.get("name") in scrub_by_pool
                else None,
                "devices_with_problems": _vdev_errors(p.get("topology") or {}),
            }
            for p in pools
        ],
        "disks": [
            {
                "name": d.get("name"),
                "model": d.get("model"),
                "serial": d.get("serial"),
                "size_bytes": d.get("size"),
                "type": d.get("type"),
                "pool": d.get("pool"),
            }
            for d in disks or []
        ],
        "storage_alerts": [
            a
            for a in _active_alerts(alerts)
            if any(h in str(a.get("class", "")).lower() for h in STORAGE_ALERT_HINTS)
        ],
    }
    if errors:
        result["partial_errors"] = errors
    return result


# ----------------------------------------------------------------------- folders


def _flatten_datasets(datasets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """pool.dataset.query may return datasets both top-level and nested as children; dedupe by id."""
    flat: dict[str, dict[str, Any]] = {}

    def walk(items: list[dict[str, Any]]) -> None:
        for d in items:
            key = str(d.get("id") or d.get("name"))
            flat.setdefault(key, d)
            walk(d.get("children") or [])

    walk(datasets)
    return list(flat.values())


def _shares_by_path(smb: Any, nfs: Any) -> dict[str, list[dict[str, Any]]]:
    by_path: dict[str, list[dict[str, Any]]] = {}
    for s in smb or []:
        if s.get("path"):
            by_path.setdefault(s["path"], []).append(
                {"protocol": "smb", "name": s.get("name"), "enabled": s.get("enabled"), "readonly": s.get("ro")}
            )
    for s in nfs or []:
        for path in [s.get("path")] + list(s.get("paths") or []):
            if path:
                by_path.setdefault(path, []).append(
                    {"protocol": "nfs", "enabled": s.get("enabled"), "readonly": s.get("ro")}
                )
    return by_path


def _dataset_summary(
    d: dict[str, Any], shares: dict[str, list[dict[str, Any]]], smb_known: bool = True
) -> dict[str, Any]:
    mountpoint = d.get("mountpoint")
    name = str(d.get("id") or d.get("name"))
    own_shares = shares.get(mountpoint, []) if mountpoint else []
    smb_names = [s.get("name") or "" for s in own_shares if s["protocol"] == "smb"] if smb_known else None
    summary = {
        "dataset": name,
        "path": mountpoint,
        # "unknown" if sharing.smb.query failed: a dataset without a known SMB share may still have one.
        "hexos_folder": hexos.is_hexos_folder(smb_names),
        "used_bytes": _parsed(d.get("used")),
        "available_bytes": _parsed(d.get("available")),
        "shares": own_shares,
    }
    role = hexos.dataset_role(name)
    if role:
        summary["hexos_role"] = role
    return summary


async def _datasets_and_shares(client: TrueNASCallable, errors: dict[str, str]):
    datasets = _flatten_datasets(await client.call("pool.dataset.query") or [])  # VERIFY
    smb = await _optional(client, errors, "sharing.smb.query")  # VERIFY
    nfs = await _optional(client, errors, "sharing.nfs.query")
    visible = [
        d for d in datasets
        if d.get("type", "FILESYSTEM") == "FILESYSTEM" and not hexos.is_internal_dataset(str(d.get("id") or d.get("name")))
    ]
    return visible, _shares_by_path(smb, nfs), smb is not None


async def list_folders(client: TrueNASCallable) -> dict[str, Any]:
    errors: dict[str, str] = {}
    datasets, shares, smb_known = await _datasets_and_shares(client, errors)
    mountpoints = {d.get("mountpoint") for d in datasets}
    result: dict[str, Any] = {
        "mapping": hexos.folder_mapping_status(),
        "folders": [_dataset_summary(d, shares, smb_known) for d in datasets],
        # HexOS shows shares as folders; these point at a directory, not a dataset of their own.
        "shares_not_on_a_dataset": [
            {"path": path, **s}
            for path, path_shares in sorted(shares.items())
            if path not in mountpoints
            for s in path_shares
        ],
    }
    if errors:
        result["partial_errors"] = errors
    return result


async def folder_details(client: TrueNASCallable, folder: str) -> dict[str, Any]:
    folder = folder.strip().rstrip("/")
    if not folder:
        raise TrueNASError("Folder name, dataset or path is required")
    errors: dict[str, str] = {}
    datasets, shares, smb_known = await _datasets_and_shares(client, errors)
    matches = [
        d for d in datasets
        if folder in (d.get("id"), d.get("name"), d.get("mountpoint"))
        or str(d.get("id") or d.get("name")).rsplit("/", 1)[-1] == folder
    ]
    if not matches:
        raise TrueNASError(f"No folder/dataset matching {folder!r}. Use list_folders to see what exists.")
    if len(matches) > 1:
        return {
            "ambiguous": True,
            "candidates": [m.get("id") or m.get("name") for m in matches],
            "hint": "Call again with the full dataset name.",
        }
    d = matches[0]
    props = {
        k: _parsed(d.get(k))
        for k in ("compression", "quota", "refquota", "readonly", "encrypted", "acltype", "recordsize", "comments")
        if k in d
    }
    snapshots = await _optional(client, errors, "pool.dataset.snapshot_count", d.get("id") or d.get("name"))
    result: dict[str, Any] = {
        "mapping": hexos.folder_mapping_status(),
        **_dataset_summary(d, shares, smb_known),
        "properties": props,
        "snapshot_count": snapshots,
        "children": [c.get("id") or c.get("name") for c in d.get("children") or []],
    }
    if errors:
        result["partial_errors"] = errors
    return result
