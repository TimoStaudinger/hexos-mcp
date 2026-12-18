"""MCP server wiring: FastMCP tools over Streamable HTTP, behind bearer auth."""

from __future__ import annotations

import logging
import sys
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from . import __version__, tools
from .auth import AuthMiddleware, StaticTokenAuthenticator
from .config import ConfigError, load_config
from .guide import GUIDES, INSTRUCTIONS, get_guide
from .truenas import TrueNASCallable, TrueNASClient

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)


def build_server(client: TrueNASCallable, host: str = "0.0.0.0", port: int = 8765) -> FastMCP:
    mcp = FastMCP("hexos", instructions=INSTRUCTIONS, host=host, port=port, stateless_http=True)

    @mcp.tool(annotations=READ_ONLY)
    async def system_overview() -> dict[str, Any]:
        """Health snapshot of the HexOS box in one call: TrueNAS version, uptime, hardware, pool usage and
        health, active alerts, and app counts by state. Start here for "how is my NAS doing?"."""
        return await tools.system_overview(client)

    @mcp.tool(annotations=READ_ONLY)
    async def list_apps() -> dict[str, Any]:
        """List installed apps with state (RUNNING/STOPPED/CRASHED/...), version, container images, update
        availability and web portals. hexos_managed: "hexos_itself" for the app that is HexOS (never change it
        in TrueNAS), "unknown" for all others - HexOS installs its curated apps as normal TrueNAS catalog apps,
        so they can't be told apart yet, and TrueNAS can convert a catalog app into a custom Compose/YAML app.
        Changes to HexOS catalog apps belong in the HexOS dashboard."""
        return await tools.list_apps(client)

    @mcp.tool(annotations=READ_ONLY)
    async def app_details(name: str) -> dict[str, Any]:
        """Full read-only detail for one app: containers, images, ports, volume mounts (host path -> container
        path), and its configuration - for custom "Install via YAML" apps this includes the Compose file.
        Secrets (env vars, tokens, passwords) are redacted server-side. Does not return container logs or the
        contents of config files inside mounted volumes. Use list_apps to find the exact name."""
        return await tools.app_details(client, name)

    @mcp.tool(annotations=READ_ONLY)
    async def storage_health() -> dict[str, Any]:
        """Storage health: pools (status, capacity, last scrub/resilver result, devices with read/write/checksum
        errors), disks, scrub schedules, and storage-related alerts. Use for "are my disks OK?" or before advising
        on storage. Disk replacement and pool changes should be done in the HexOS dashboard."""
        return await tools.storage_health(client)

    @mcp.tool(annotations=READ_ONLY)
    async def list_folders() -> dict[str, Any]:
        """List datasets (internal ones hidden) with size and SMB/NFS shares. hexos_folder=true marks datasets
        that HexOS shows as folders: HexOS treats a dataset as a folder when it has an SMB share ("unknown" if the
        SMB shares couldn't be read). Which name HexOS displays is not verified yet. HexOS folders should be
        created/changed in the HexOS dashboard."""
        return await tools.list_folders(client)

    @mcp.tool(annotations=READ_ONLY)
    async def folder_details(folder: str) -> dict[str, Any]:
        """Details for one folder by name, dataset name (pool/name) or path (/mnt/pool/name): usage, shares,
        key ZFS properties, snapshot count, sub-folders, and whether HexOS shows it as a folder (see list_folders)."""
        return await tools.folder_details(client, folder)

    @mcp.tool(
        annotations=READ_ONLY,
        description=(
            "Background guide on a HexOS topic, shipped with this server. Read it before giving non-trivial "
            f"advice. Topics: {', '.join(sorted(GUIDES))}."
        ),
    )
    async def get_hexos_guide(topic: str) -> str:
        return get_guide(topic)

    return mcp


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        config = load_config()
    except ConfigError as e:
        print(f"hexos-mcp: configuration error: {e}", file=sys.stderr)
        sys.exit(2)

    import uvicorn

    logging.getLogger(__name__).info("hexos-mcp %s starting with %r", __version__, config)
    client = TrueNASClient(config)
    mcp = build_server(client, config.host, config.port)
    # Client auth is pluggable (see docs/auth.md); today it is one static bearer token.
    app = AuthMiddleware(mcp.streamable_http_app(), StaticTokenAuthenticator(config.mcp_auth_token))
    uvicorn.run(app, host=config.host, port=config.port, log_level="info", proxy_headers=False)


if __name__ == "__main__":
    main()
