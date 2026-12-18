import tempfile
import unittest

from hexos_mcp.config import ConfigError, load_config, normalize_fingerprint

TOKEN = "t" * 40
BASE = {"TRUENAS_HOST": "nas.local", "TRUENAS_USERNAME": "mcp-ro", "TRUENAS_API_KEY": "1-abc", "MCP_AUTH_TOKEN": TOKEN}


class ConfigTests(unittest.TestCase):
    def test_minimal(self):
        c = load_config(BASE)
        self.assertEqual(c.truenas_url, "wss://nas.local/api/current")
        self.assertEqual(c.port, 8765)
        self.assertIsNone(c.cert_fingerprint)

    def test_repr_hides_secrets(self):
        r = repr(load_config(BASE))
        self.assertNotIn("1-abc", r)
        self.assertNotIn(TOKEN, r)

    def test_requires_auth_token(self):
        env = dict(BASE)
        del env["MCP_AUTH_TOKEN"]
        with self.assertRaises(ConfigError):
            load_config(env)
        with self.assertRaises(ConfigError):
            load_config({**BASE, "MCP_AUTH_TOKEN": "short"})

    def test_requires_username_and_key(self):
        for missing in ("TRUENAS_USERNAME", "TRUENAS_API_KEY", "TRUENAS_HOST"):
            env = {k: v for k, v in BASE.items() if k != missing}
            with self.assertRaises(ConfigError, msg=missing):
                load_config(env)

    def test_rejects_plain_ws(self):
        env = {k: v for k, v in BASE.items() if k != "TRUENAS_HOST"}
        with self.assertRaises(ConfigError):
            load_config({**env, "TRUENAS_URL": "ws://nas.local/api/current"})
        self.assertEqual(load_config({**env, "TRUENAS_URL": "wss://nas:8443/api/current"}).truenas_url,
                         "wss://nas:8443/api/current")

    def test_secret_files(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("1-fromfile\n")
        env = {k: v for k, v in BASE.items() if k != "TRUENAS_API_KEY"}
        self.assertEqual(load_config({**env, "TRUENAS_API_KEY_FILE": f.name}).truenas_api_key, "1-fromfile")
        with self.assertRaises(ConfigError):
            load_config({**BASE, "TRUENAS_API_KEY_FILE": f.name})

    def test_fingerprint(self):
        fp = ":".join(["AB"] * 32)
        self.assertEqual(normalize_fingerprint(fp), "ab" * 32)
        self.assertEqual(normalize_fingerprint("sha256:" + "CD" * 32), "cd" * 32)
        with self.assertRaises(ConfigError):
            normalize_fingerprint("abc")
        with self.assertRaises(ConfigError):
            load_config({**BASE, "TRUENAS_CERT_FINGERPRINT": fp, "TRUENAS_CA_FILE": "/x"})
