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
- The app named "hexos" is HexOS itself. Never suggest updating, editing or removing it in TrueNAS; it updates \
itself.
- Some HexOS concepts are only partly mapped. Apart from the hexos app itself, hexos_managed is "unknown": HexOS \
installs its curated apps as ordinary TrueNAS catalog apps. HexOS folders are datasets with an SMB share \
(hexos_folder=true). The HexOS version is not exposed. A value of "unknown" can also mean the underlying query \
failed (see partial_errors). Say so instead of guessing.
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

HexOS itself runs on the box as a TrueNAS app named "hexos" (TrueNAS catalog, community train, image \
eshtek/hexos). It talks to TrueNAS through the TrueNAS API and updates itself. It can be added to an existing \
TrueNAS server, so a box may hold pools, shares and apps that were set up in TrueNAS before HexOS.

Mapping status (sources: docs/mapping.md in the hexos-mcp repo):
- Apps: HexOS installs curated apps as normal TrueNAS catalog apps, and its "custom" scripts as TrueNAS's generic \
"iX App". In the API these look the same as apps installed from the TrueNAS UI, so hexos_managed is "unknown" for \
them. HexOS doesn't install custom Compose ("Install via YAML") apps, but TrueNAS can convert an installed catalog \
app into one, so those are "unknown" too. It is "hexos_itself" for the hexos app.
- Folders: HexOS shows a dataset as a folder when it has an SMB share; a dataset without one is not a folder in \
HexOS (hexos_folder=false). hexos_folder is "unknown" when the SMB shares couldn't be read. Which name HexOS \
displays is not verified yet.
- HexOS version: not exposed through the TrueNAS API as far as known; the TrueNAS version is reported instead. \
system_overview's hexos_app shows whether the hexos app is installed and running ("unknown" if the apps couldn't \
be read).
""",
    "apps": """\
# Apps

- The "hexos" app is HexOS itself. Don't touch it in TrueNAS; if it's not RUNNING, the HexOS dashboard can't reach \
the box. HexOS installs its own updates.
- Apps from the HexOS catalog: manage (install, update, settings) from the HexOS dashboard. TrueNAS shows them as \
normal catalog apps (truenas_install_kind "catalog", or "ix_app" for HexOS's custom scripts), so the API alone \
can't tell them apart from apps installed in the TrueNAS UI.
- HexOS app installs may create snapshots named hexos-app-<app>-<id>-<timestamp>; HexOS keeps the newest two.
- Custom apps ("Install via YAML"): the Compose YAML is the source of truth. app_details returns it with \
secrets redacted. HexOS doesn't install apps this way, but TrueNAS can convert a catalog app (also one from the \
HexOS catalog) into a custom app, so a custom app may still have come from HexOS. Changing it currently means\
 editing the app in the HexOS/TrueNAS UI.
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
- Folders: a HexOS folder is a dataset with an SMB share. HexOS encrypts new folders by default (autogenerated \
key kept in the TrueNAS key store, so they unlock at boot). Datasets under <pool>/hexos-backups hold Buddy Backup \
copies this box stores for someone else; they are encrypted and not the user's own files.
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
