"""Offline unit tests for MCP JSON-RPC server, CLI flags, and .actor JSON schemas."""

from __future__ import annotations

import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from src.engine import RadarEngine
from src.main import run_cli
from src.mcp_server import KevNvdMcpServer
from tests.test_sources_and_engine import _StubFetcher


class TestMcpCliAndSchemas(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
        self.engine = RadarEngine(
            fetcher=_StubFetcher(),
            now_provider=lambda: self.now,
            sleep_fn=lambda _: None,
        )

    def test_actor_schemas_and_ppe_plan_valid(self) -> None:
        actor_dir = _PROJECT_ROOT / ".actor"
        for filename in (
            "actor.json",
            "input_schema.json",
            "output_schema.json",
            "dataset_schema.json",
            "pay_per_event_plan.json",
        ):
            path = actor_dir / filename
            self.assertTrue(path.is_file(), f"Missing {path}")
            json.loads(path.read_text(encoding="utf-8"))

        plan = json.loads((actor_dir / "pay_per_event_plan.json").read_text(encoding="utf-8"))
        self.assertEqual(plan["pricingModel"], "PAY_PER_EVENT")
        events = {e["eventName"]: e for e in plan["events"]}
        self.assertIn("apify-actor-start", events)
        self.assertIn("kev-feed-synced", events)
        self.assertIn("nvd-cve-queried", events)
        self.assertIn("cve-priority-triaged", events)
        for ev in events.values():
            self.assertEqual(round(ev["priceUsd"] * 1_000_000), ev["priceMicroUsd"])

    def test_mcp_stdio_roundtrip(self) -> None:
        server = KevNvdMcpServer(engine=self.engine)
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/list"},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": {"uri": "kev-nvd-radar://pricing"},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "lookup_cve_intelligence",
                    "arguments": {"cve_ids": ["CVE-2024-3094"]},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "get_kev_security_brief",
                    "arguments": {"vendors": ["Palo Alto Networks"], "kev_only": True},
                },
            },
        ]
        stdin_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        stdout_buf = io.StringIO()
        server.serve_stdio(stdin=stdin_buf, stdout=stdout_buf)

        responses = [
            json.loads(line)
            for line in stdout_buf.getvalue().splitlines()
            if line.strip()
        ]
        # Notification produces no response -> 6 responses
        self.assertEqual(len(responses), 6)
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "cisa-kev-nvd-radar-mcp")
        tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
        self.assertIn("search_kev_nvd_vulnerabilities", tool_names)
        self.assertIn("lookup_cve_intelligence", tool_names)
        self.assertIn("get_kev_security_brief", tool_names)
        self.assertIn("list_intel_sources", tool_names)

        lookup_sc = responses[4]["result"]["structuredContent"]
        self.assertEqual(lookup_sc["total_returned"], 1)
        self.assertEqual(lookup_sc["vulnerabilities"][0]["cve_id"], "CVE-2024-3094")

        brief_text = responses[5]["result"]["content"][0]["text"]
        self.assertIn("CVE-2024-3400", brief_text)

    def test_cli_json_and_markdown_modes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = run_cli(
                ["--vendors", "Microsoft", "--kev-only", "--format", "markdown"],
                engine=self.engine,
            )
        self.assertEqual(rc, 0)
        self.assertIn("CVE-2026-145693", buf.getvalue())
        self.assertIn("KEV_SECURITY_BRIEF.md", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
