import hashlib
import ssl
import unittest

from hexos_mcp.config import load_config
from hexos_mcp.truenas import build_ssl_context, certificate_matches

from .test_config import BASE


class TLSTests(unittest.TestCase):
    def test_certificate_matches(self):
        der = b"fake-der-cert"
        fp = hashlib.sha256(der).hexdigest()
        self.assertTrue(certificate_matches(der, fp))
        self.assertFalse(certificate_matches(b"other", fp))
        self.assertFalse(certificate_matches(None, fp))

    def test_default_context_verifies(self):
        ctx = build_ssl_context(load_config(BASE))
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_pinned_context_defers_to_fingerprint_check(self):
        ctx = build_ssl_context(load_config({**BASE, "TRUENAS_CERT_FINGERPRINT": "ab" * 32}))
        self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)
