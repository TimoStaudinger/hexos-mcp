"""Tests for scripts/discover_hexos_mapping.py (collection against the fake, and sanitising)."""

import importlib.util
import json
import os
import stat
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
        # A Plex claim token links the server to an account: a secret.
        self.assertEqual(self.r("app.query")[0]["config"]["env"]["PLEX_CLAIM"], REDACTED)
        self.assertNotIn("claim-xyz", self.dumped)
        raw = {"app.query": {"result": [{"config": {"env": {"DB_PASSWORD": "pw"}}}]}}
        self.assertEqual(discover.sanitize(raw)["app.query"]["result"][0]["config"]["env"]["DB_PASSWORD"], REDACTED)

    def test_generic_hostname_not_scrubbed_everywhere(self):
        raw = {"system.info": {"result": {"hostname": "hexos"}},
               "app.query": {"result": [{"name": "hexos", "image": "eshtek/hexos:latest"}]}}
        clean = discover.sanitize(raw)
        self.assertEqual(clean["system.info"]["result"]["hostname"], "[HOSTNAME]")
        self.assertEqual(clean["app.query"]["result"][0], {"name": "hexos", "image": "eshtek/hexos:latest"})


    def test_env_records_redacted(self):
        # iX App / HexOS install-script env vars: {name, value} records.
        raw = {"app.query": {"result": [{"config": {
            "envs": [{"name": "DB_PASSWORD", "value": "pw-secret"}, {"name": "TZ", "value": "UTC"}],
            "additional_envs": [{"name": "PLEX_CLAIM", "value": "claim-secret"}],
        }}]}}
        dumped = json.dumps(discover.sanitize(raw))
        self.assertNotIn("pw-secret", dumped)
        self.assertNotIn("claim-secret", dumped)
        self.assertIn('"UTC"', dumped)

    def test_compose_string_parsed_before_redaction(self):
        compose = (
            "services:\n"
            "  db:\n"
            "    image: postgres:16\n"
            "    environment: {POSTGRES_PASSWORD: inline-secret, TZ: UTC}\n"
            "  app:\n"
            "    image: example/app:1\n"
            "    environment:\n"
            "      DB_PASSWORD: |\n"
            "        block-secret\n"
        )
        raw = {"app.query": {"result": [{"name": "x", "config": {"custom_compose_config_string": compose}}]}}
        cfg = discover.sanitize(raw)["app.query"]["result"][0]["config"]
        dumped = json.dumps(cfg)
        self.assertNotIn("inline-secret", dumped)
        self.assertNotIn("block-secret", dumped)
        self.assertNotIn("custom_compose_config_string", cfg)
        services = cfg["custom_compose_config"]["services"]
        self.assertEqual(services["db"]["image"], "postgres:16")
        self.assertEqual(services["db"]["environment"]["TZ"], "UTC")

    def test_unparseable_compose_string_dropped(self):
        for bad in ("services: [unclosed\n  password: |\n    block-secret\n", "just a string block-secret"):
            raw = {"app.query": {"result": [{"config": {"custom_compose_config_string": bad}}]}}
            cfg = discover.sanitize(raw)["app.query"]["result"][0]["config"]
            self.assertEqual(cfg["custom_compose_config_string"], discover.DROPPED_COMPOSE, bad)

    def test_app_hostname_not_scrubbed_globally(self):
        raw = {"system.info": {"result": {"hostname": "example-nas"}},
               "app.query": {"result": [{"name": "pihole", "config": {"network": {"hostname": "pihole"}},
                                         "image": "pihole/pihole:2024.07.0", "note": "on example-nas"}]}}
        app = discover.sanitize(raw)["app.query"]["result"][0]
        self.assertEqual(app["config"]["network"]["hostname"], "[HOSTNAME]")  # the field itself is scrubbed
        self.assertEqual((app["name"], app["image"]), ("pihole", "pihole/pihole:2024.07.0"))
        self.assertEqual(app["note"], "on [HOSTNAME]")  # the box's own hostname still is, everywhere

    def test_user_alias_only_in_user_fields(self):
        raw = {"user.query": {"result": [{"username": "media", "uid": 3000}]},
               "app.query": {"result": [{"name": "media", "config": {"run_as": {"user": "media"}}}]},
               "sharing.smb.query": {"result": [{"name": "media", "path": "/mnt/tank/media"}]},
               "pool.dataset.query": {"result": [{"id": "tank/x", "owner": "media"}]}}
        clean = discover.sanitize(raw)
        self.assertEqual(clean["user.query"]["result"][0]["username"], "user-1")
        self.assertEqual(clean["app.query"]["result"][0]["name"], "media")
        self.assertEqual(clean["app.query"]["result"][0]["config"]["run_as"]["user"], "user-1")
        self.assertEqual(clean["sharing.smb.query"]["result"][0]["name"], "media")
        self.assertEqual(clean["pool.dataset.query"]["result"][0]["owner"], "user-1")

    def test_registry_ip_in_image_scrubbed(self):
        raw = {"app.query": {"result": [{
            "image": "192.0.2.30:5000/team/app:1.2.3",
            "active_workloads": {"images": ["198.51.100.7/team/app:1.2.3.4"]},
            "repo_tags": ["example/app:1.2.3.4"],
            "version": "25.04.2.6",
        }]}}
        app = discover.sanitize(raw)["app.query"]["result"][0]
        self.assertEqual(app["image"], "[IP]:5000/team/app:1.2.3")
        self.assertEqual(app["active_workloads"]["images"], ["[IP]/team/app:1.2.3.4"])
        self.assertEqual(app["repo_tags"], ["example/app:1.2.3.4"])
        self.assertEqual(app["version"], "25.04.2.6")

    def test_drop_keys_only_in_user_records(self):
        raw = {"user.query": {"result": [{"username": "apps", "home": "/var/empty", "email": None}]},
               "api_key.query": {"result": [{"name": "k", "key": "1-abc"}]},
               "app.query": {"result": [{"labels": [{"key": "com.example.hexos", "value": "1"}],
                                         "config": {"home": {"path": "/config"}}}]}}
        clean = discover.sanitize(raw)
        self.assertEqual(clean["user.query"]["result"][0], {"username": "apps"})
        self.assertEqual(clean["api_key.query"]["result"][0], {"name": "k"})
        app = clean["app.query"]["result"][0]
        self.assertEqual(app["labels"], [{"key": "com.example.hexos", "value": "1"}])
        self.assertEqual(app["config"]["home"], {"path": "/config"})

    def test_guid_property_objects_scrubbed(self):
        raw = {"pool.dataset.query": {"result": [{
            "id": "tank/x",
            "guid": {"parsed": "9876543210987654321", "value": "9876543210987654321", "rawvalue": "9876543210987654321",
                     "source": "NONE"},
            "comments": {"value": "copy of 9876543210987654321"},
        }]}}
        d = discover.sanitize(raw)["pool.dataset.query"]["result"][0]
        self.assertNotIn("9876543210987654321", json.dumps(d))
        self.assertEqual(d["guid"]["value"], "[SERIAL]")

    def test_system_version_kept(self):
        raw = {"system.version": {"params": [], "result": "TrueNAS-SCALE-25.04.2.6"},
               "system.info": {"params": [], "result": {"version": "25.04.2.6"}}}
        clean = discover.sanitize(raw)
        self.assertEqual(clean["system.version"]["result"], "TrueNAS-SCALE-25.04.2.6")
        self.assertEqual(discover.summarize(clean)["versions"]["system.version"], "TrueNAS-SCALE-25.04.2.6")

    def test_hexos_mentions_include_list_elements(self):
        raw = {"app.query": {"result": [{"name": "x", "active_workloads": {"images": ["eshtek/hexos:latest"]},
                                         "repo_tags": ["eshtek/hexos:latest"]}]}}
        paths = [h["path"] for h in discover.hexos_mentions(raw)]
        self.assertIn("$.app.query.result[0].active_workloads.images[0]", paths)
        self.assertIn("$.app.query.result[0].repo_tags[0]", paths)


class ConnectionFailures(unittest.IsolatedAsyncioTestCase):
    async def test_aborts_on_lost_connection_or_login(self):
        class DropsAfterProbe(FakeTrueNAS):
            async def call(self, method, *params):
                if self.calls:  # the probe succeeded; every reconnect fails to log in
                    self.calls.append((method, params))
                    raise discover.TrueNASConnectionError("TrueNAS login failed")
                return await super().call(method, *params)

        fake = DropsAfterProbe()
        with self.assertRaises(discover.TrueNASConnectionError):
            await discover.collect(fake)
        self.assertEqual(len(fake.calls), 2)  # the probe, then one failed attempt - no more logins

    async def test_query_errors_still_fall_through(self):
        raw = await discover.collect(FakeTrueNAS(failing={"app.query"}))
        self.assertEqual(len(raw["app.query"]["errors"]), 2)


class ReportFile(unittest.IsolatedAsyncioTestCase):
    async def test_report_is_owner_only(self):
        env = {"TRUENAS_HOST": "nas.invalid", "TRUENAS_USERNAME": "ro", "TRUENAS_API_KEY": "k"}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, env, clear=True):
            out = Path(tmp) / "r.json"
            out.write_text("old")
            os.chmod(out, 0o644)
            await discover.run(out, client_factory=lambda cfg: FakeTrueNAS())
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            fresh = Path(tmp) / "new.json"
            old_umask = os.umask(0o022)  # the usual default, which would make a plain file world-readable
            try:
                await discover.run(fresh, client_factory=lambda cfg: FakeTrueNAS())
            finally:
                os.umask(old_umask)
            self.assertEqual(stat.S_IMODE(fresh.stat().st_mode), 0o600)
            self.assertIn("summary", json.loads(out.read_text()))


if __name__ == "__main__":
    unittest.main()


class UrlHosts(unittest.TestCase):
    def scrub(self, s, key="value"):
        return discover.Sanitizer().scrub_string(s, key)

    def test_personal_domains_in_urls_are_replaced(self):
        self.assertEqual(self.scrub("https://nas.example.org/ui"), "https://[HOST]/ui")
        self.assertEqual(self.scrub("NEXTCLOUD_URL=https://cloud.my-family.example:8443"),
                         "NEXTCLOUD_URL=https://[HOST]:8443")
        self.assertEqual(self.scrub("https://user@private.example.net/x"), "https://user@[HOST]/x")

    def test_relay_label_is_replaced_but_suffix_kept(self):
        self.assertEqual(self.scrub("https://hexos-mcp.k7pqm4tz.relay.hexos.com/mcp"),
                         "https://[HOST].relay.hexos.com/mcp")

    def test_public_services_and_local_names_are_kept(self):
        for s in ("https://ghcr.io/owner/app", "https://registry-1.docker.io/v2/", "https://deck.hexos.com",
                  "http://localhost:8080", "http://db:5432", "https://github.com/eshtek/hexos-docs"):
            self.assertEqual(self.scrub(s), s)

    def test_ip_urls_left_to_ip_pass(self):
        self.assertEqual(self.scrub("http://192.0.2.10:30013/"), "http://[IP]:30013/")
