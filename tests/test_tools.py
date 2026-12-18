import json
import unittest

from hexos_mcp import tools
from hexos_mcp.redact import REDACTED
from hexos_mcp.truenas import TrueNASError

from .fake_truenas import FakeTrueNAS


class AppTools(unittest.IsolatedAsyncioTestCase):
    async def test_list_apps(self):
        out = await tools.list_apps(FakeTrueNAS())
        self.assertEqual(out["count"], 2)
        names = [a["name"] for a in out["apps"]]
        self.assertEqual(names, ["jellyfin", "otel-collector"])
        otel = out["apps"][1]
        self.assertEqual(otel["images"], ["otel/opentelemetry-collector-contrib:0.115.0"])
        self.assertTrue(otel["truenas_custom_app"])
        self.assertEqual(otel["hexos_managed"], "unknown")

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
        self.assertEqual(out["pools"][0]["used_percent"], 25.0)
        self.assertEqual(len(out["active_alerts"]), 2)  # dismissed one dropped
        self.assertEqual(out["apps_by_state"], {"RUNNING": 1, "STOPPED": 1})

    async def test_overview_degrades_gracefully(self):
        out = await tools.system_overview(FakeTrueNAS(failing={"alert.list"}))
        self.assertIn("alert.list", out["partial_errors"])
        self.assertEqual(out["active_alerts"], [])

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
        names = [f["dataset"] for f in out["folders"]]
        self.assertEqual(names, ["tank", "tank/Media"])
        self.assertEqual(out["mapping"]["status"], "provisional")
        media = out["folders"][1]
        self.assertEqual(media["shares"][0]["name"], "Media")

    async def test_folder_details(self):
        out = await tools.folder_details(FakeTrueNAS(), "Media")
        self.assertEqual(out["dataset"], "tank/Media")
        self.assertEqual(out["snapshot_count"], 12)
        self.assertEqual(out["properties"]["compression"], "LZ4")
        with self.assertRaises(TrueNASError):
            await tools.folder_details(FakeTrueNAS(), "Nope")
