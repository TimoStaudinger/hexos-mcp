import unittest

from hexos_mcp.redact import REDACTED, is_secret_key, redact, redact_string


class RedactTests(unittest.TestCase):
    def test_secret_keys(self):
        for k in ("password", "DB_PASSWORD", "api_key", "apiKey", "DT_API_TOKEN", "client_secret", "Authorization",
                  "PLEX_CLAIM", "claim_token"):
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

    def test_name_value_records(self):
        # TrueNAS/iX app env vars and HexOS install scripts store env vars as {name, value} records.
        config = {
            "envs": [{"name": "DB_PASSWORD", "value": "pw1"}, {"name": "TZ", "value": "UTC"}],
            "additional_envs": [{"name": "PLEX_CLAIM", "value": "claim-abc"}],
            "environment": [{"key": "API_TOKEN", "value": "tok", "default": "tok0"}],
            "labels": [{"key": "app.auth.basic", "value": {"user": "u", "hash": "h"}}],
            "flags": [{"name": "SECRET_ENABLED", "value": True}],
        }
        out = redact(config)
        self.assertEqual(out["envs"], [{"name": "DB_PASSWORD", "value": REDACTED}, {"name": "TZ", "value": "UTC"}])
        self.assertEqual(out["additional_envs"], [{"name": "PLEX_CLAIM", "value": REDACTED}])
        self.assertEqual(out["environment"], [{"key": "API_TOKEN", "value": REDACTED, "default": REDACTED}])
        self.assertEqual(out["labels"], [{"key": "app.auth.basic", "value": {"user": REDACTED, "hash": REDACTED}}])
        self.assertEqual(out["flags"], [{"name": "SECRET_ENABLED", "value": True}])  # booleans stay visible
        for secret in ("pw1", "claim-abc", "tok", "tok0"):
            self.assertNotIn(secret, str(out))

    def test_record_with_innocent_name_kept(self):
        rec = {"name": "PUID", "value": "568", "description": "user id"}
        self.assertEqual(redact(rec), rec)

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


class SecretWordTests(unittest.TestCase):
    def test_key_like_names_are_secret(self):
        for k in ("APP_KEY", "NETBIRD_SETUP_KEY", "MASTER_KEY", "HMAC_KEY", "SETUP_KEY", "WG_PSK",
                  "JWT_SECRET", "jwt", "hexos-key", "KEY_FILE", "signing.key", "ssh_keys"):
            self.assertTrue(is_secret_key(k), k)

    def test_key_inside_words_or_bare_is_not(self):
        for k in ("KEYCLOAK_URL", "keyboard_layout", "monkey", "key", "keys", "turnkey", "keyformat"):
            self.assertFalse(is_secret_key(k), k)

    def test_env_values_redacted(self):
        out = redact({"environment": {"NETBIRD_SETUP_KEY": "A1B2C3D4-E5F6", "TZ": "UTC"},
                      "env": ["APP_KEY=base64:abcdef", "TZ=UTC"],
                      "envs": [{"name": "WG_PSK", "value": "psk-value"}]})
        self.assertEqual(out["environment"]["NETBIRD_SETUP_KEY"], REDACTED)
        self.assertEqual(out["environment"]["TZ"], "UTC")
        self.assertEqual(out["env"], [f"APP_KEY={REDACTED}", "TZ=UTC"])
        self.assertEqual(out["envs"][0]["value"], REDACTED)

    def test_label_records_keep_their_key_field(self):
        # Labels are stored as {"key": ..., "value": ...}; "key" itself must not count as secret.
        out = redact({"labels": [{"key": "com.example.role", "value": "web"}]})
        self.assertEqual(out["labels"][0], {"key": "com.example.role", "value": "web"})
