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
        self.assertEqual(hexos.app_management({"name": "a", "custom_app": True})["hexos_managed"], "no")
        ix = hexos.app_management({"name": "a", "metadata": {"name": "ix-app", "train": "stable", "version": "1.4.9"}})
        self.assertEqual(ix["hexos_managed"], "unknown")
        self.assertEqual(ix["truenas_catalog_app"], {"name": "ix-app", "train": "stable", "version": "1.4.9"})

    def test_summary(self):
        self.assertEqual(hexos.hexos_app_summary([]), {"installed": False})
        self.assertEqual(hexos.hexos_app_summary(None), {"installed": False})
        s = hexos.hexos_app_summary([{"name": "hexos", "state": "STOPPED", "human_version": "latest_1.0.1",
                                      "metadata": {"name": "hexos", "train": "community"}}])
        self.assertEqual((s["state"], s["app_package_version"], s["truenas_install_kind"]),
                         ("STOPPED", "latest_1.0.1", "catalog"))

    def test_version_stays_unknown(self):
        self.assertEqual(hexos.hexos_version({"version": "25.10.8"}), "unknown")


class HexosDatasets(unittest.TestCase):
    def test_roles(self):
        self.assertEqual(hexos.dataset_role("tank/hexos-backups/abc123"), "buddy_backup_hosting")
        self.assertIsNone(hexos.dataset_role("tank/my-hexos-backups"))
        self.assertIsNone(hexos.dataset_role("tank/Media"))

    def test_folder_rule(self):
        self.assertTrue(hexos.is_hexos_folder(["Media"]))
        self.assertFalse(hexos.is_hexos_folder([]))


if __name__ == "__main__":
    unittest.main()
