"""Wiring tests for the FastMCP server. Need the real `mcp` package (skipped otherwise)."""

import json
import unittest

try:
    import mcp  # noqa: F401
    HAVE_MCP = True
except ImportError:
    HAVE_MCP = False

from .fake_truenas import FakeTrueNAS

EXPECTED_TOOLS = {"system_overview", "list_apps", "app_details", "storage_health",
                  "list_folders", "folder_details", "get_hexos_guide"}


@unittest.skipUnless(HAVE_MCP, "mcp package not installed")
class ServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from hexos_mcp.server import build_server
        self.server = build_server(FakeTrueNAS())

    async def test_tools_registered_read_only(self):
        listed = await self.server.list_tools()
        self.assertEqual({t.name for t in listed}, EXPECTED_TOOLS)
        for t in listed:
            self.assertTrue(t.annotations and t.annotations.readOnlyHint, t.name)
            self.assertTrue(t.description, t.name)
        guide = next(t for t in listed if t.name == "get_hexos_guide")
        self.assertIn("apps", guide.description)

    async def test_instructions(self):
        self.assertIn("read-only", self.server.instructions)

    async def test_call_app_details(self):
        result = await self.server.call_tool("app_details", {"name": "otel-collector"})
        text = json.dumps(result, default=str)
        self.assertIn("otel-collector", text)
        self.assertNotIn("dt0c01", text)
