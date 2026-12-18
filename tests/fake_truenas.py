"""A fake TrueNAS client returning canned responses shaped like the 25.04 API docs.

The shapes are from documentation, not captured from a real HexOS box.
TODO: replace with fixtures recorded from a real box (secrets scrubbed).
"""

from __future__ import annotations

from typing import Any

from hexos_mcp.truenas import TrueNASError

COMPOSE = """\
services:
  otel-collector:
    image: otel/opentelemetry-collector-contrib:0.115.0
    environment:
      DT_ENDPOINT: https://abc12345.live.dynatrace.com/api/v2/otlp
      DT_API_TOKEN: dt0c01.ABCDEFGHIJKLMNOPQRSTUVWX.ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOP
      TZ: Europe/Berlin
    volumes:
      - /mnt/tank/apps/otel:/etc/otelcol-contrib:ro
"""

APPS = [
    {
        "name": "otel-collector",
        "id": "otel-collector",
        "state": "RUNNING",
        "custom_app": True,
        "human_version": "1.0.0",
        "version": "1.0.0",
        "upgrade_available": False,
        "image_updates_available": False,
        "metadata": {"name": "otel-collector"},
        "notes": "Admin password: hunter2\nOpen the UI on port 4318",
        "portals": {},
        "active_workloads": {
            "containers": 1,
            "used_ports": [{"container_port": 4318, "protocol": "tcp", "host_ports": [{"host_port": 4318, "host_ip": "0.0.0.0"}]}],
            "container_details": [
                {
                    "id": "abc",
                    "service_name": "otel-collector",
                    "image": "otel/opentelemetry-collector-contrib:0.115.0",
                    "state": "running",
                    "port_config": [],
                    "volume_mounts": [
                        {"source": "/mnt/tank/apps/otel", "destination": "/etc/otelcol-contrib", "mode": "ro", "type": "bind"}
                    ],
                }
            ],
        },
        "config": {"custom_compose_config_string": COMPOSE},
    },
    {
        "name": "jellyfin",
        "id": "jellyfin",
        "state": "STOPPED",
        "custom_app": False,
        "human_version": "10.10.3_1.2.3",
        "upgrade_available": True,
        "metadata": {"name": "jellyfin", "train": "community", "version": "1.2.3"},
        "portals": {"Web UI": "http://0.0.0.0:30013/"},
        "active_workloads": {"containers": 0, "container_details": []},
        "config": {"run_as": {"user": 568}, "jellyfin": {"api_key": "s3cr3t-value", "published_server_url": ""}},
    },
    {
        # The HexOS agent, shaped after truenas/apps ix-dev/community/hexos.
        "name": "hexos",
        "id": "hexos",
        "state": "RUNNING",
        "custom_app": False,
        "human_version": "latest_1.0.1",
        "version": "1.0.1",
        "upgrade_available": False,
        "metadata": {"name": "hexos", "train": "community", "version": "1.0.1", "title": "HexOS"},
        "portals": {"HexOS": "http://0.0.0.0:43706/"},
        "active_workloads": {
            "containers": 1,
            "container_details": [{"service_name": "hexos", "image": "eshtek/hexos:latest", "state": "running"}],
        },
        "config": {"HEXOS_INSTALL": "catalog"},
    },
]

POOLS = [
    {
        "name": "tank",
        "status": "ONLINE",
        "healthy": True,
        "warning": False,
        "status_detail": None,
        "size": 4_000_000_000_000,
        "allocated": 1_000_000_000_000,
        "free": 3_000_000_000_000,
        "scan": {"function": "SCRUB", "state": "FINISHED", "errors": 0, "percentage": 100.0,
                 "start_time": {"$date": 1700000000000}, "end_time": {"$date": 1700003600000}},
        "topology": {
            "data": [
                {
                    "type": "MIRROR", "name": "mirror-0", "status": "ONLINE",
                    "stats": {"read_errors": 0, "write_errors": 0, "checksum_errors": 0},
                    "children": [
                        {"type": "DISK", "name": "sda1", "disk": "sda", "status": "ONLINE",
                         "stats": {"read_errors": 0, "write_errors": 0, "checksum_errors": 3}},
                        {"type": "DISK", "name": "sdb1", "disk": "sdb", "status": "ONLINE",
                         "stats": {"read_errors": 0, "write_errors": 0, "checksum_errors": 0}},
                    ],
                }
            ],
            "cache": [], "log": [], "spare": [], "special": [], "dedup": [],
        },
    }
]

DATASETS = [
    {"id": "tank", "name": "tank", "type": "FILESYSTEM", "mountpoint": "/mnt/tank",
     "used": {"parsed": 10}, "available": {"parsed": 20},
     "children": [
         {"id": "tank/Media", "name": "tank/Media", "type": "FILESYSTEM", "mountpoint": "/mnt/tank/Media",
          "used": {"parsed": 5}, "available": {"parsed": 20}, "compression": {"parsed": "LZ4"}, "children": []},
         {"id": "tank/ix-apps", "name": "tank/ix-apps", "type": "FILESYSTEM", "mountpoint": "/mnt/.ix-apps",
          "used": {"parsed": 1}, "available": {"parsed": 20}, "children": []},
         {"id": "tank/hexos-backups", "name": "tank/hexos-backups", "type": "FILESYSTEM",
          "mountpoint": "/mnt/tank/hexos-backups", "used": {"parsed": 2}, "available": {"parsed": 20}, "children": []},
     ]},
    {"id": "tank/Media", "name": "tank/Media", "type": "FILESYSTEM", "mountpoint": "/mnt/tank/Media",
     "used": {"parsed": 5}, "available": {"parsed": 20}, "children": []},
]

RESPONSES: dict[str, Any] = {
    "system.info": {"hostname": "hexos", "version": "25.04.2", "uptime_seconds": 3600.0,
                    "model": "Intel N100", "cores": 4, "physmem": 16_000_000_000, "timezone": "Europe/Berlin"},
    "pool.query": POOLS,
    "alert.list": [
        {"level": "WARNING", "klass": "ZpoolCapacityWarning", "formatted": "Pool tank is 80% full", "dismissed": False},
        {"level": "INFO", "klass": "Update", "formatted": "Update available", "dismissed": True},
        {"level": "CRITICAL", "klass": "CertificateExpired", "formatted": "Cert expired", "dismissed": False},
    ],
    "disk.query": [{"name": "sda", "model": "WDC", "serial": "S1", "size": 2_000_000_000_000, "type": "HDD", "pool": "tank"}],
    "pool.scrub.query": [{"pool_name": "tank", "enabled": True, "threshold": 35, "schedule": {"dow": "7"}}],
    "pool.dataset.query": DATASETS,
    "sharing.smb.query": [
        {"path": "/mnt/tank/Media", "name": "Media", "enabled": True, "ro": False},
        {"path": "/mnt/tank/Media/Kids", "name": "Kids", "enabled": True, "ro": True},
    ],
    "sharing.nfs.query": [],
    "pool.dataset.snapshot_count": 12,
}


class FakeTrueNAS:
    def __init__(self, overrides: dict[str, Any] | None = None, failing: set[str] | None = None):
        self.responses = {**RESPONSES, **(overrides or {})}
        self.failing = failing or set()
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    async def call(self, method: str, *params: Any) -> Any:
        self.calls.append((method, params))
        if method in self.failing:
            raise TrueNASError(f"{method} failed: [ENOENT] simulated")
        if method == "app.query":
            filters = params[0] if params else []
            apps = APPS
            for field, op, value in filters:
                assert op == "="
                apps = [a for a in apps if a.get(field) == value]
            return [dict(a) for a in apps]
        if method == "app.config":
            return next((a["config"] for a in APPS if a["name"] == params[0]), None)
        if method not in self.responses:
            raise TrueNASError(f"{method} failed: method not faked")
        return self.responses[method]
