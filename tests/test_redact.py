import unittest

from hexos_mcp.redact import REDACTED, is_secret_key, redact, redact_string


class RedactTests(unittest.TestCase):
    def test_secret_keys(self):
        for k in ("password", "DB_PASSWORD", "api_key", "apiKey", "DT_API_TOKEN", "client_secret", "Authorization"):
            self.assertTrue(is_secret_key(k), k)
        for k in ("image", "TZ", "DT_ENDPOINT", "PUID", "volumes", "token_type"):
            self.assertFalse(is_secret_key(k), k)

    def test_structured(self):
        data = {"env": {"DB_PASSWORD": "x", "TZ": "UTC"}, "nested": [{"token": "abc", "port": 80}], "password": None}
        out = redact(data)
        self.assertEqual(out["env"]["DB_PASSWORD"], REDACTED)
        self.assertEqual(out["env"]["TZ"], "UTC")
        self.assertEqual(out["nested"][0], {"token": REDACTED, "port": 80})
        self.assertIsNone(out["password"])
        self.assertEqual(data["env"]["DB_PASSWORD"], "x", "input must not be mutated")

    def test_nested_secret_object_keeps_shape(self):
        out = redact({"credentials": {"user": "bob", "pass": "x"}})
        self.assertEqual(out, {"credentials": {"user": REDACTED, "pass": REDACTED}})

    def test_env_list_entries(self):
        out = redact(["API_KEY=abc123", "TZ=UTC", "MY_SECRET=x y z"])
        self.assertEqual(out, [f"API_KEY={REDACTED}", "TZ=UTC", f"MY_SECRET={REDACTED}"])

    def test_yaml_lines(self):
        s = "image: foo\n  password: hunter2\n  user: bob\n"
        self.assertEqual(redact_string(s), f"image: foo\n  password: {REDACTED}\n  user: bob\n")

    def test_value_patterns(self):
        cases = {
            "Authorization=Api-Token dt0c01.AAAA.BBBB": "dt0c01",
            "headers: Bearer abcdefghijklmnop": "abcdefghijklmnop",
            "postgres://user:pa55word@db:5432/x": "pa55word",
            "token is ghp_abcdefghijklmnopqrstuvwxyz0123": "ghp_",
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpM": "eyJ",
            "-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----": "MIIabc",
        }
        for text, secret in cases.items():
            out = redact_string(text)
            self.assertNotIn(secret, out, text)
            self.assertIn(REDACTED, out, text)

    def test_leaves_normal_text(self):
        for s in ("http://0.0.0.0:30013/", "otel/opentelemetry-collector-contrib:0.115.0",
                  "image@sha256:" + "a" * 64, "/mnt/tank/apps/otel:/etc/otelcol-contrib:ro"):
            self.assertEqual(redact_string(s), s)
