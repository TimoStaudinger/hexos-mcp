"""Server instructions and longer guides shipped with the server."""

from __future__ import annotations

INSTRUCTIONS = """\
This server gives read-only access to a HexOS home NAS. HexOS is built on TrueNAS SCALE; \
the tools speak HexOS terms but read the TrueNAS API underneath.

Ground rules:
- Verify live state with a tool before assuming anything about the box; don't rely on memory of earlier calls \
if the user may have changed something since.
- Everything here is read-only. When the user wants a change, tell them where to make it: apps installed from \
the HexOS app catalog and HexOS folders are owned by HexOS and should be changed in the HexOS dashboard \
(deck.hexos.com), not in the TrueNAS UI, which can conflict with HexOS.
- Some HexOS concepts are not mapped yet: whether an app is HexOS-managed shows as "unknown", and "folders" are \
raw TrueNAS datasets. Say so instead of guessing.
- Secrets in configs are redacted server-side ([REDACTED]). Never ask the user to paste them into the chat.
- Container logs and file contents inside app volumes are not available through these tools.
- Call get_hexos_guide for background on a topic before giving non-trivial advice.
"""

GUIDES: dict[str, str] = {
    "overview": """\
# HexOS and TrueNAS

HexOS is a home-NAS operating system built on TrueNAS SCALE. HexOS adds a simplified web dashboard \
(deck.hexos.com) and a curated app catalog. Underneath, storage is ZFS (pools and datasets) and apps run as \
Docker Compose projects managed by TrueNAS.

This MCP server talks to the TrueNAS API on the box (JSON-RPC over WebSocket) with an API key, ideally one \
belonging to a read-only user. It is unofficial and not affiliated with HexOS.

Mapping status:
- Apps: TrueNAS reports state, images, ports, mounts and config. Whether HexOS manages an app is NOT detected yet.
- Folders: shown as datasets + SMB/NFS shares on the same path. The precise HexOS folder mapping is NOT known yet.
- HexOS version: not exposed yet; the TrueNAS version is reported instead.
""",
    "apps": """\
# Apps

- Apps from the HexOS catalog: manage (install, update, settings) from the HexOS dashboard.
- Custom apps ("Install via YAML"): the Compose YAML is the source of truth. app_details returns it with \
secrets redacted. Changing it currently means editing the app in the HexOS/TrueNAS UI.
- App states: RUNNING, DEPLOYING, STOPPED, STOPPING, CRASHED. A CRASHED app usually needs its logs checked in \
the UI; logs are not available through this server yet.
- Mounts: host paths under /mnt/<pool>/... are datasets; under .ix-apps are TrueNAS-managed app volumes.
- Config files an app reads from a mounted host path are not visible via the API; ask the user to check the \
file, or look at where it comes from (e.g. a git repo).
""",
    "storage": """\
# Storage

- A pool is healthy when status is ONLINE and healthy is true. DEGRADED means redundancy is reduced (a disk \
failed or is missing) - data is still available but should be addressed soon.
- Non-zero read/write/checksum errors on a device are worth flagging even if the pool is ONLINE.
- Scrubs read all data to detect silent corruption; a last scrub with errors > 0 deserves attention. HexOS/TrueNAS \
schedule them periodically.
- Replacing disks or changing pool layout should be done through the HexOS dashboard.
""",
    "safety": """\
# Safety and security

- The server is read-only. Write tools, if ever added, will sit behind a separate key and flag and only touch \
things HexOS doesn't own (e.g. custom YAML apps).
- Redaction is best-effort: secret-looking keys and well-known token formats are replaced server-side. Treat \
anything that slipped through as sensitive and don't repeat it.
- Don't suggest editing things in the TrueNAS UI that HexOS owns; HexOS may overwrite or break on it.
""",
}


def get_guide(topic: str) -> str:
    key = topic.strip().lower()
    if key in GUIDES:
        return GUIDES[key]
    return f"Unknown topic {topic!r}. Available topics: {', '.join(sorted(GUIDES))}."
