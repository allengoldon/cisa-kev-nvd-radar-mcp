"""JSON-RPC 2.0 stdio Model Context Protocol (MCP) Server for CISA KEV & NVD CVE Radar."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, IO, List, Mapping, Optional

from src import __version__
from src.engine import RadarEngine
from src.models import RadarConfig
from src.sources import get_supported_sources_catalog

MCP_PROTOCOL_VERSION: str = "2024-11-05"
PACKAGE_ROOT: Path = Path(__file__).resolve().parent.parent


def _load_pricing_plan() -> Dict[str, Any]:
    plan_path = PACKAGE_ROOT / ".actor" / "pay_per_event_plan.json"
    if plan_path.is_file():
        return json.loads(plan_path.read_text(encoding="utf-8"))
    return {"pricingModel": "PAY_PER_EVENT", "events": []}


TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "search_kev_nvd_vulnerabilities",
        "description": (
            "Search and prioritize CISA Known Exploited Vulnerabilities (KEV) and NIST NVD CVE 2.0 "
            "records by vendor, product, CVSS severity, ransomware campaign use, CWE, and lookback window."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "default": ""},
                "keywords": {"type": "array", "items": {"type": "string"}},
                "cve_ids": {"type": "array", "items": {"type": "string"}},
                "sources": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Subset of ['cisa_kev', 'nvd_cve'].",
                },
                "vendors": {"type": "array", "items": {"type": "string"}},
                "products": {"type": "array", "items": {"type": "string"}},
                "severities": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Subset of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE'].",
                },
                "min_cvss_score": {"type": "number", "default": 0.0},
                "ransomware_only": {"type": "boolean", "default": False},
                "kev_only": {"type": "boolean", "default": False},
                "cwes": {"type": "array", "items": {"type": "string"}},
                "lookback_days": {"type": "integer", "default": 0},
                "max_nvd_enrichments": {"type": "integer", "default": 5},
                "max_nvd_pages": {"type": "integer", "default": 1},
                "max_output_items": {"type": "integer", "default": 25},
                "max_budget_usd": {"type": "number"},
            },
        },
    },
    {
        "name": "lookup_cve_intelligence",
        "description": (
            "Look up one or more exact CVE IDs across CISA KEV and NIST NVD CVE 2.0, returning "
            "CVSS score/vector, SSVC exploitation status, ransomware linkage, BOD due date, and remediation SLA."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cve_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of exact CVE identifiers (for example: ['CVE-2024-3094']).",
                },
                "max_budget_usd": {"type": "number"},
            },
            "required": ["cve_ids"],
        },
    },
    {
        "name": "get_kev_security_brief",
        "description": (
            "Generate an executive Markdown remediation brief (KEV_SECURITY_BRIEF.md) ranking "
            "CISA KEV and NVD vulnerabilities with P0-P3 remediation SLAs and action cards."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "default": ""},
                "vendors": {"type": "array", "items": {"type": "string"}},
                "products": {"type": "array", "items": {"type": "string"}},
                "severities": {"type": "array", "items": {"type": "string"}},
                "ransomware_only": {"type": "boolean", "default": False},
                "kev_only": {"type": "boolean", "default": False},
                "lookback_days": {"type": "integer", "default": 0},
                "max_nvd_enrichments": {"type": "integer", "default": 5},
                "max_output_items": {"type": "integer", "default": 15},
            },
        },
    },
    {
        "name": "list_intel_sources",
        "description": (
            "List official CISA KEV & NIST NVD CVE 2.0 API endpoints, DevSecOps matrix synergy, "
            "and SSRF/zero-PII compliance policy."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]


RESOURCE_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "uri": "kev-nvd-radar://sources",
        "name": "Official CISA KEV & NVD CVE Sources",
        "description": "Official vulnerability feed endpoints and DevSecOps matrix integration.",
        "mimeType": "application/json",
    },
    {
        "uri": "kev-nvd-radar://pricing",
        "name": "Pay-Per-Event Pricing Plan",
        "description": "Apify Pay-Per-Event (PPE) event definitions and USD rates.",
        "mimeType": "application/json",
    },
]


class KevNvdMcpServer:
    """Stateless JSON-RPC 2.0 MCP server wrapping RadarEngine."""

    def __init__(self, engine: Optional[RadarEngine] = None) -> None:
        self._engine = engine or RadarEngine()

    def handle_request(self, request: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        """Process a single JSON-RPC 2.0 request object and return a response dict (or None for notifications)."""
        if not isinstance(request, Mapping):
            return self._error(None, -32600, "Invalid Request: expected JSON object.")

        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") if isinstance(request.get("params"), Mapping) else {}

        if not isinstance(method, str) or not method:
            return self._error(req_id, -32600, "Invalid Request: missing method.")

        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            return self._result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {
                        "name": "cisa-kev-nvd-radar-mcp",
                        "version": __version__,
                    },
                },
            )

        if method == "ping":
            return self._result(req_id, {})

        if method == "tools/list":
            return self._result(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            return self._handle_tool_call(req_id, params)

        if method == "resources/list":
            return self._result(req_id, {"resources": RESOURCE_DEFINITIONS})

        if method == "resources/read":
            return self._handle_resource_read(req_id, params)

        return self._error(req_id, -32601, f"Method not found: {method}")

    def _handle_tool_call(
        self, req_id: Any, params: Mapping[str, Any]
    ) -> Dict[str, Any]:
        tool_name = str(params.get("name") or "").strip()
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, Mapping):
            return self._error(req_id, -32602, "Tool arguments must be a JSON object.")

        if tool_name == "list_intel_sources":
            payload = {"sources": get_supported_sources_catalog()}
            return self._result(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, indent=2, ensure_ascii=True),
                        }
                    ],
                    "structuredContent": payload,
                    "isError": False,
                },
            )

        if tool_name == "search_kev_nvd_vulnerabilities":
            config = RadarConfig.from_input(
                arguments,
                env_max_charge_usd=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
                env_nvd_api_key=os.environ.get("NVD_API_KEY"),
            )
            result = self._engine.run(config)
            summary = result.to_summary_dict()
            return self._result(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(summary, indent=2, ensure_ascii=True),
                        }
                    ],
                    "structuredContent": summary,
                    "isError": False,
                },
            )

        if tool_name == "lookup_cve_intelligence":
            merged_args = dict(arguments)
            cves = merged_args.get("cve_ids") or merged_args.get("cveIds")
            if not cves:
                return self._error(req_id, -32602, "lookup_cve_intelligence requires 'cve_ids'.")
            merged_args.setdefault("max_nvd_enrichments", 25)
            config = RadarConfig.from_input(
                merged_args,
                env_max_charge_usd=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
                env_nvd_api_key=os.environ.get("NVD_API_KEY"),
            )
            result = self._engine.run(config)
            summary = result.to_summary_dict()
            return self._result(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(summary, indent=2, ensure_ascii=True),
                        }
                    ],
                    "structuredContent": summary,
                    "isError": False,
                },
            )

        if tool_name == "get_kev_security_brief":
            config = RadarConfig.from_input(
                arguments,
                env_max_charge_usd=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
                env_nvd_api_key=os.environ.get("NVD_API_KEY"),
            )
            result = self._engine.run(config)
            return self._result(
                req_id,
                {
                    "content": [{"type": "text", "text": result.markdown_brief}],
                    "structuredContent": {
                        "run_timestamp": result.run_timestamp,
                        "total_returned": result.total_returned,
                        "billing": result.billing,
                        "markdown_brief": result.markdown_brief,
                    },
                    "isError": False,
                },
            )

        return self._error(req_id, -32602, f"Unknown tool: {tool_name}")

    def _handle_resource_read(
        self, req_id: Any, params: Mapping[str, Any]
    ) -> Dict[str, Any]:
        uri = str(params.get("uri") or "").strip()
        if uri == "kev-nvd-radar://sources":
            text = json.dumps(get_supported_sources_catalog(), indent=2, ensure_ascii=True)
            return self._result(
                req_id,
                {
                    "contents": [
                        {"uri": uri, "mimeType": "application/json", "text": text}
                    ]
                },
            )
        if uri == "kev-nvd-radar://pricing":
            text = json.dumps(_load_pricing_plan(), indent=2, ensure_ascii=True)
            return self._result(
                req_id,
                {
                    "contents": [
                        {"uri": uri, "mimeType": "application/json", "text": text}
                    ]
                },
            )
        return self._error(req_id, -32602, f"Unknown resource URI: {uri}")

    def serve_stdio(
        self,
        stdin: Optional[IO[str]] = None,
        stdout: Optional[IO[str]] = None,
    ) -> None:
        """Serve newline-delimited JSON-RPC 2.0 MCP traffic over stdio."""
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout

        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = self._error(None, -32700, f"Parse error: {exc}")
                out_stream.write(json.dumps(resp, ensure_ascii=True) + "\n")
                out_stream.flush()
                continue

            response = self.handle_request(request)
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=True) + "\n")
                out_stream.flush()

    @staticmethod
    def _result(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }


def run_mcp_stdio(engine: Optional[RadarEngine] = None) -> int:
    server = KevNvdMcpServer(engine=engine)
    server.serve_stdio()
    return 0
