import unittest
from unittest import mock

from hexos_mcp import truenas
from hexos_mcp.config import load_config
from hexos_mcp.truenas import TrueNASClient, TrueNASConnectionError, TrueNASLoginError

from .test_config import BASE


class LoginBackoffTests(unittest.IsolatedAsyncioTestCase):
    async def test_rejected_login_is_not_retried_until_cooldown(self):
        client = TrueNASClient(load_config(BASE))
        attempts = []

        async def failing_connect():
            attempts.append(1)
            raise TrueNASLoginError("TrueNAS login failed (response_type='AUTH_ERR')")

        with mock.patch.object(client, "_connect", failing_connect), \
                mock.patch.object(truenas.time, "monotonic", return_value=1000.0):
            with self.assertRaises(TrueNASLoginError):
                await client.call("system.info")
            for _ in range(5):  # e.g. the model retrying tool calls
                with self.assertRaises(TrueNASLoginError) as ctx:
                    await client.call("system.info")
                self.assertIn("not retrying", str(ctx.exception))
        self.assertEqual(len(attempts), 1)

        with mock.patch.object(client, "_connect", failing_connect), \
                mock.patch.object(truenas.time, "monotonic",
                                  return_value=1000.0 + truenas.LOGIN_RETRY_SECONDS + 1):
            with self.assertRaises(TrueNASLoginError):
                await client.call("system.info")
        self.assertEqual(len(attempts), 2)

    async def test_connection_errors_do_not_trigger_cooldown(self):
        client = TrueNASClient(load_config(BASE))
        attempts = []

        async def unreachable():
            attempts.append(1)
            raise TrueNASConnectionError("Cannot connect to TrueNAS (Connection refused).")

        with mock.patch.object(client, "_connect", unreachable):
            for _ in range(3):
                with self.assertRaises(TrueNASConnectionError):
                    await client.call("system.info")
        self.assertEqual(len(attempts), 3)
