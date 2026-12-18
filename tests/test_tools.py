import json
import unittest

from hexos_mcp import tools
from hexos_mcp.redact import REDACTED
from hexos_mcp.truenas import TrueNASError

from .fake_truenas import FakeTrueNAS


class AppTools(unittest.IsolatedAsyncioTestCase):
    async def test_list_apps(self):
        out = await tools.list_apps(FakeTrueNAS())
        self.assertEqual(out["count"], 3)
        apps = {a["name"]: a for a in out["apps"]}
        self.assertEqual(list(apps), ["hexos", "jellyfin", "otel-collector"])
        otel = apps["otel-collector"]
        self.assertEqual(otel["images"], ["otel/opentelemetry-collector-contrib:0.115.0"])
        self.assertTrue(otel["truenas_custom_app"])
        self.assertEqual(otel["truenas_install_kind"], "compose_yaml")
        self.assertEqual(otel["hexos_managed"], "unknown")
        jellyfin = apps["jellyfin"]
        self.assertEqual(jellyfin["truenas_install_kind"], "catalog")
        self.assertEqual(jellyfin["truenas_catalog_app"], {"name": "jellyfin", "train": "community", "version": "1.2.3"})
        self.assertEqual(jellyfin["hexos_managed"], "unknown")
        self.assertEqual(apps["hexos"]["hexos_managed"], "hexos_itself")

    async def test_app_details_custom_compose_is_parsed_and_redacted(self):
        out = await tools.app_details(FakeTrueNAS(), "otel-collector")
        dumped = json.dumps(out)
        self.assertNotIn("dt0c01", dumped)
        self.assertNotIn("hunter2", dumped)
        env = out["config"]["custom_compose_config"]["services"]["otel-collector"]["environment"]
        self.assertEqual(env["DT_API_TOKEN"], REDACTED)
        self.assertEqual(env["TZ"], "Europe/Berlin")
        self.assertIn("dynatrace.com", env["DT_ENDPOINT"])
        mount = out["containers"][0]["mounts"][0]
        self.assertEqual((mount["source"], mount["destination"]), ("/mnt/tank/apps/otel", "/etc/otelcol-contrib"))
        self.assertNotIn("partial_errors", out)

    async def test_app_details_catalog_config_redacted(self):
        out = await tools.app_details(FakeTrueNAS(), "jellyfin")
        self.assertEqual(out["config"]["jellyfin"]["api_key"], REDACTED)
        self.assertEqual(out["config"]["run_as"], {"user": 568})

    async def test_app_details_falls_back_to_app_config(self):
        class NoInlineConfig(FakeTrueNAS):
            async def call(self, method, *params):
                result = await super().call(method, *params)
                if method == "app.query":
                    for a in result:
                        a.pop("config", None)
                return result

        fake = NoInlineConfig()
        out = await tools.app_details(fake, "jellyfin")
        self.assertIn(("app.config", ("jellyfin",)), fake.calls)
        self.assertEqual(out["config"]["jellyfin"]["api_key"], REDACTED)

    async def test_app_details_unknown_app_lists_names(self):
        with self.assertRaises(TrueNASError) as ctx:
            await tools.app_details(FakeTrueNAS(), "nope")
        self.assertIn("jellyfin", str(ctx.exception))


class SystemAndStorage(unittest.IsolatedAsyncioTestCase):
    async def test_overview(self):
        out = await tools.system_overview(FakeTrueNAS())
        self.assertEqual(out["truenas_version"], "25.04.2")
        self.assertEqual(out["hexos_version"], "unknown")
        self.assertEqual(out["hexos_app"]["installed"], True)
        self.assertEqual(out["hexos_app"]["state"], "RUNNING")
        self.assertEqual(out["hexos_app"]["images"], ["eshtek/hexos:latest"])
        self.assertEqual(out["hexos_app"]["app_package_version"], "1.0.1")
        self.assertEqual(out["pools"][0]["used_percent"], 25.0)
        self.assertEqual(len(out["active_alerts"]), 2)  # dismissed one dropped
        self.assertEqual(out["apps_by_state"], {"RUNNING": 2, "STOPPED": 1})

    async def test_overview_degrades_gracefully(self):
        out = await tools.system_overview(FakeTrueNAS(failing={"alert.list"}))
        self.assertIn("alert.list", out["partial_errors"])
        self.assertEqual(out["active_alerts"], [])

    async def test_overview_app_query_failure_is_unknown(self):
        out = await tools.system_overview(FakeTrueNAS(failing={"app.query"}))
        self.assertIn("app.query", out["partial_errors"])
        self.assertEqual(out["hexos_app"], {"installed": "unknown"})

    async def test_storage_health(self):
        out = await tools.storage_health(FakeTrueNAS())
        pool = out["pools"][0]
        self.assertEqual(pool["last_scan"]["function"], "SCRUB")
        self.assertEqual(pool["scrub_schedule"]["threshold"], 35)
        self.assertEqual(pool["devices_with_problems"],
                         [{"device": "sda", "type": "DISK", "status": "ONLINE", "read": 0, "write": 0, "checksum": 3}])
        self.assertEqual([a["class"] for a in out["storage_alerts"]], ["ZpoolCapacityWarning"])


class Folders(unittest.IsolatedAsyncioTestCase):
    async def test_list_folders_dedupes_and_hides_internal(self):
        out = await tools.list_folders(FakeTrueNAS())
        folders = {f["dataset"]: f for f in out["folders"]}
        self.assertEqual(list(folders), ["tank", "tank/Media", "tank/hexos-backups"])
        self.assertEqual(out["mapping"]["status"], "partial")
        media = folders["tank/Media"]
        self.assertEqual(media["shares"][0]["name"], "Media")
        self.assertTrue(media["hexos_folder"])
        self.assertFalse(folders["tank"]["hexos_folder"])
        self.assertEqual(folders["tank/hexos-backups"]["hexos_role"], "buddy_backup_hosting")
        self.assertNotIn("hexos_role", media)
        self.assertEqual([(s["path"], s["name"]) for s in out["shares_not_on_a_dataset"]],
                         [("/mnt/tank/Media/Kids", "Kids")])

    async def test_nfs_share_alone_is_not_a_hexos_folder(self):
        fake = FakeTrueNAS(overrides={
            "sharing.smb.query": [],
            "sharing.nfs.query": [{"path": "/mnt/tank/Media", "enabled": True, "ro": False}],
        })
        out = await tools.list_folders(fake)
        media = next(f for f in out["folders"] if f["dataset"] == "tank/Media")
        self.assertEqual(media["shares"][0]["protocol"], "nfs")
        self.assertFalse(media["hexos_folder"])

    async def test_smb_query_failure_makes_hexos_folder_unknown(self):
        fake = FakeTrueNAS(failing={"sharing.smb.query"})
        out = await tools.list_folders(fake)
        self.assertIn("sharing.smb.query", out["partial_errors"])
        self.assertEqual({f["hexos_folder"] for f in out["folders"]}, {"unknown"})
        detail = await tools.folder_details(fake, "Media")
        self.assertEqual(detail["hexos_folder"], "unknown")
        self.assertIn("sharing.smb.query", detail["partial_errors"])

    async def test_folder_details(self):
        out = await tools.folder_details(FakeTrueNAS(), "Media")
        self.assertEqual(out["dataset"], "tank/Media")
        self.assertEqual(out["snapshot_count"], 12)
        self.assertEqual(out["properties"]["compression"], "LZ4")
        self.assertTrue(out["hexos_folder"])
        with self.assertRaises(TrueNASError):
            await tools.folder_details(FakeTrueNAS(), "Nope")


class UnparseableCompose(unittest.IsolatedAsyncioTestCase):
    async def test_unparseable_compose_is_dropped_not_returned(self):
        bad = "services:\n  app:\n    environment:\n      DB_PASSWORD: |\n        s3cr3t-block\n   bad: [unclosed\n"

        class BadCompose(FakeTrueNAS):
            async def call(self, method, *params):
                result = await super().call(method, *params)
                if method == "app.query":
                    for a in result:
                        a["config"] = {"custom_compose_config_string": bad}
                return result

        out = await tools.app_details(BadCompose(), "otel-collector")
        self.assertNotIn("s3cr3t-block", json.dumps(out))
        self.assertIn("DROPPED", out["config"]["custom_compose_config_string"])
