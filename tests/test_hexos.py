import unittest

from hexos_mcp import hexos


class HexosApp(unittest.TestCase):
    def test_hexos_app_by_name(self):
        self.assertTrue(hexos.is_hexos_app({"name": "hexos"}))

    def test_hexos_app_by_image_under_other_name(self):
        # Older installs replace the catalog app with HexOS's own app; match on the image too.
        for image in ("eshtek/hexos:latest", "docker.io/eshtek/hexos:dev", "eshtek/hexos@sha256:abc"):
            app = {"name": "something", "active_workloads": {"container_details": [{"image": image}]}}
            self.assertTrue(hexos.is_hexos_app(app), image)

    def test_not_hexos_app(self):
        for image in ("eshtek/hexos-helper:1", "example/hexos:1", "registry:5000/eshtek/hexos:1"):
            app = {"name": "x", "active_workloads": {"images": [image]}}
            self.assertFalse(hexos.is_hexos_app(app), image)

    def test_install_kinds(self):
        self.assertEqual(hexos.truenas_install_kind({"custom_app": True}), "compose_yaml")
        self.assertEqual(hexos.truenas_install_kind({"metadata": {"name": "ix-app", "train": "stable"}}), "ix_app")
        self.assertEqual(hexos.truenas_install_kind({"metadata": {"name": "plex", "train": "stable"}}), "catalog")
        self.assertEqual(hexos.truenas_install_kind({}), "unknown")

    def test_management(self):
        self.assertEqual(hexos.app_management({"name": "hexos", "custom_app": True})["hexos_managed"], "hexos_itself")
        # A catalog app (also one HexOS installed) can be converted to a custom app (app.convert_to_custom).
        compose = hexos.app_management({"name": "a", "custom_app": True})
        self.assertEqual((compose["hexos_managed"], compose["truenas_install_kind"]), ("unknown", "compose_yaml"))
        self.assertIn("convert", compose["note"])
        ix = hexos.app_management({"name": "a", "metadata": {"name": "ix-app", "train": "stable", "version": "1.4.9"}})
        self.assertEqual(ix["hexos_managed"], "unknown")
        self.assertEqual(ix["truenas_catalog_app"], {"name": "ix-app", "train": "stable", "version": "1.4.9"})

    def test_summary(self):
        self.assertEqual(hexos.hexos_app_summary([]), {"installed": False})
        # None: app.query failed, so whether HexOS is installed is unknown, not false.
        self.assertEqual(hexos.hexos_app_summary(None), {"installed": "unknown"})
        s = hexos.hexos_app_summary([{"name": "hexos", "state": "STOPPED", "human_version": "latest_1.0.1",
                                      "version": "1.0.1", "metadata": {"name": "hexos", "train": "community"}}])
        self.assertEqual((s["state"], s["app_package_version"], s["truenas_install_kind"]),
                         ("STOPPED", "1.0.1", "catalog"))
        # No top-level version: fall back to the catalog metadata, never human_version.
        s = hexos.hexos_app_summary([{"name": "hexos", "human_version": "latest_1.0.1",
                                      "metadata": {"version": "1.0.1"}}])
        self.assertEqual(s["app_package_version"], "1.0.1")

    def test_version_stays_unknown(self):
        self.assertEqual(hexos.hexos_version({"version": "25.10.8"}), "unknown")


class HexosDatasets(unittest.TestCase):
    def test_roles(self):
        self.assertEqual(hexos.dataset_role("tank/hexos-backups/abc123"), "buddy_backup_hosting")
        self.assertEqual(hexos.dataset_role("tank/hexos-backups"), "buddy_backup_hosting")
        self.assertIsNone(hexos.dataset_role("tank/my-hexos-backups"))
        # Only directly under the pool.
        self.assertIsNone(hexos.dataset_role("hexos-backups"))
        self.assertIsNone(hexos.dataset_role("hexos-backups/Media"))
        self.assertIsNone(hexos.dataset_role("tank/media/hexos-backups"))
        self.assertIsNone(hexos.dataset_role("tank/Media"))

    def test_folder_rule(self):
        self.assertTrue(hexos.is_hexos_folder(["Media"]))
        self.assertFalse(hexos.is_hexos_folder([]))
        self.assertEqual(hexos.is_hexos_folder(None), "unknown")


if __name__ == "__main__":
    unittest.main()
