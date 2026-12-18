"""Tests for scripts/discover_hexos_mapping.py (collection against the fake, and sanitising)."""

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hexos_mcp.redact import REDACTED

from .fake_truenas import FakeTrueNAS

_SPEC = importlib.util.spec_from_file_location(
    "discover_hexos_mapping", Path(__file__).resolve().parent.parent / "scripts" / "discover_hexos_mapping.py"
)
discover = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(discover)

SENSITIVE = {
    "system.info": {"hostname": "example-nas", "version": "25.04.2.6", "system_serial": "SER123456789",
                    "hostid": "abcdef012345"},
    "disk.query": [{"name": "sda", "serial": "WD-WX12345678", "devname": "ata-WDC_WD40_WD-WX12345678"}],
    "user.query": [
        {"username": "alice", "full_name": "Alice Example", "email": "alice@example.com", "uid": 3000,
         "home": "/mnt/tank/home/alice", "smbhash": "abc"},
        {"username": "apps", "uid": 568},
        {"username": "hexos-api", "uid": 3001},
    ],
    "api_key.query": [{"name": "HexOS", "username": "alice", "key": "1-abcdef", "keyhash": "$pbkdf2$x"}],
    "sharing.smb.query": [{"path": "/mnt/tank/media", "name": "media", "comment": "share for alice"}],
    "pool.query": [{"name": "tank", "guid": "12345678901234567890"}],
    "app.query": [{"name": "plex", "metadata": {"name": "plex", "train": "stable"}, "human_version": "1.41.3.9314_1.2.3",
                   "portals": {"Web UI": "http://192.0.2.20:32400/web"},
                   "active_workloads": {"container_details": [{"image": "plexinc/pms-docker:1.41.3.9314"}]},
                   "config": {"network": {"mac": "aa:bb:cc:dd:ee:ff", "host_ip": "2001:db8::1ff:fe23:4567:890a",
                                          "bind": "0.0.0.0", "cron": "10:00:00"},
                              "env": {"PLEX_CLAIM": "claim-xyz", "ADVERTISE_IP": "http://198.51.100.5:32400/"}}}],
}


class Collect(unittest.IsolatedAsyncioTestCase):
    async def test_collect_records_results_and_failures(self):
        fake = FakeTrueNAS(failing={"system.vendor.name"})
        raw = await discover.collect(fake)
        self.assertEqual(set(raw), {label for label, _, _ in discover.QUERIES})
        self.assertIn("result", raw["app.query"])
        self.assertEqual(raw["app.query"]["params"], [[], {"extra": {"retrieve_config": True}}])
        self.assertIn("errors", raw["system.vendor.name"])
        # Unfaked methods fall through every variant and record each error.
        self.assertEqual(len(raw["pool.dataset.query"].get("errors", [])), 0)
        self.assertEqual(len(raw["zfs.snapshot.query[hexos-app-]"]["errors"]), 3)

    async def test_stops_when_first_call_fails(self):
        fake = FakeTrueNAS(failing={"system.info"})
        with self.assertRaises(discover.TrueNASError):
            await discover.collect(fake)
        self.assertEqual(len(fake.calls), 1)

    async def test_only_read_methods(self):
        fake = FakeTrueNAS()
        await discover.collect(fake)
        for method, _ in fake.calls:
            self.assertRegex(method, r"(\.query|^system\.(info|version|product_type|vendor\.(name|is_vendored)))$")

    async def test_report_end_to_end(self):
        raw = await discover.collect(FakeTrueNAS())
        report = discover.build_report(raw)
        dumped = json.dumps(report)
        self.assertNotIn("dt0c01", dumped)
        self.assertNotIn("hunter2", dumped)
        names = [a["name"] for a in report["summary"]["apps"]]
        self.assertIn("hexos", names)
        paths = [h["path"] for h in report["hexos_mentions"]]
        self.assertTrue(any(p.startswith("$.app.query") for p in paths), paths)
        media = next(d for d in report["summary"]["datasets"] if d["name"] == "tank/Media")
        self.assertEqual(media["smb_share"], "Media")

    async def test_run_writes_file(self):
        env = {"TRUENAS_HOST": "nas.invalid", "TRUENAS_USERNAME": "ro", "TRUENAS_API_KEY": "k"}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, env, clear=True):
            out = Path(tmp) / "r.json"
            await discover.run(out, client_factory=lambda cfg: FakeTrueNAS())
            data = json.loads(out.read_text())
        self.assertIn("summary", data)
        self.assertNotIn("nas.invalid", json.dumps(data))


class Sanitize(unittest.TestCase):
    def setUp(self):
        raw = {k: {"params": [], "result": v} for k, v in SENSITIVE.items()}
        self.clean = discover.sanitize(raw)
        self.dumped = json.dumps(self.clean)

    def r(self, label):
        return self.clean[label]["result"]

    def test_identifiers_removed(self):
        for needle in ("example-nas", "SER123456789", "abcdef012345", "WD-WX12345678", "12345678901234567890",
                       "Alice Example", "alice@example.com", "192.0.2.20", "198.51.100.5", "aa:bb:cc:dd:ee:ff",
                       "2001:db8::1ff:fe23:4567:890a", "smbhash", "1-abcdef", "pbkdf2"):
            self.assertNotIn(needle, self.dumped, needle)
        self.assertEqual(self.r("system.info")["hostname"], "[HOSTNAME]")
        self.assertEqual(self.r("disk.query")[0]["devname"], "ata-WDC_WD40_[SERIAL]")

    def test_users_aliased_by_exact_match(self):
        users = self.r("user.query")
        self.assertEqual([u["username"] for u in users], ["user-1", "apps", "hexos-api"])
        self.assertEqual(self.r("api_key.query")[0], {"name": "HexOS", "username": "user-1"})
        # Not a substring rewrite: the comment keeps its words, paths keep their names.
        self.assertEqual(self.r("sharing.smb.query")[0]["comment"], "share for alice")

    def test_useful_values_kept(self):
        self.assertEqual(self.r("system.info")["version"], "25.04.2.6")
        plex = self.r("app.query")[0]
        self.assertEqual(plex["human_version"], "1.41.3.9314_1.2.3")
        self.assertEqual(plex["active_workloads"]["container_details"][0]["image"], "plexinc/pms-docker:1.41.3.9314")
        self.assertEqual(plex["config"]["network"]["bind"], "0.0.0.0")
        self.assertEqual(plex["config"]["network"]["cron"], "10:00:00")
        self.assertEqual(plex["portals"]["Web UI"], "http://[IP]:32400/web")
        self.assertEqual(self.r("sharing.smb.query")[0]["path"], "/mnt/tank/media")

    def test_redact_runs_first(self):
        self.assertEqual(self.r("app.query")[0]["config"]["env"]["PLEX_CLAIM"], "claim-xyz")  # not a secret key name
        raw = {"app.query": {"result": [{"config": {"env": {"DB_PASSWORD": "pw"}}}]}}
        self.assertEqual(discover.sanitize(raw)["app.query"]["result"][0]["config"]["env"]["DB_PASSWORD"], REDACTED)

    def test_generic_hostname_not_scrubbed_everywhere(self):
        raw = {"system.info": {"result": {"hostname": "hexos"}},
               "app.query": {"result": [{"name": "hexos", "image": "eshtek/hexos:latest"}]}}
        clean = discover.sanitize(raw)
        self.assertEqual(clean["system.info"]["result"]["hostname"], "[HOSTNAME]")
        self.assertEqual(clean["app.query"]["result"][0], {"name": "hexos", "image": "eshtek/hexos:latest"})


if __name__ == "__main__":
    unittest.main()
