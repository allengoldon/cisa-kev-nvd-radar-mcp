"""Apify Actor and local CLI entrypoint for CISA KEV & NVD CVE Security Intelligence Radar."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from src.engine import RadarEngine
from src.mcp_server import run_mcp_stdio
from src.models import RadarConfig, SUPPORTED_SOURCES


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cisa-kev-nvd-radar-mcp",
        description=(
            "Query official CISA Known Exploited Vulnerabilities (KEV) and NIST NVD CVE 2.0 "
            "intelligence with deterministic remediation priority scoring and KEV_SECURITY_BRIEF.md."
        ),
    )
    parser.add_argument("--query", type=str, default="", help="Optional free-text search query.")
    parser.add_argument(
        "--keywords",
        type=str,
        default="",
        help="Comma-separated OR-matched keywords.",
    )
    parser.add_argument(
        "--cve-ids",
        type=str,
        default="",
        help="Comma-separated exact CVE IDs (e.g. CVE-2024-3094,CVE-2021-44228).",
    )
    parser.add_argument(
        "--sources",
        type=str,
        default=",".join(SUPPORTED_SOURCES),
        help="Comma-separated sources: cisa_kev,nvd_cve.",
    )
    parser.add_argument(
        "--vendors",
        type=str,
        default="",
        help="Comma-separated vendor names (e.g. Microsoft,Cisco,Apache).",
    )
    parser.add_argument(
        "--products",
        type=str,
        default="",
        help="Comma-separated product names (e.g. Exchange Server,PAN-OS).",
    )
    parser.add_argument(
        "--severities",
        type=str,
        default="",
        help="Comma-separated CVSS severities: CRITICAL,HIGH,MEDIUM,LOW,NONE.",
    )
    parser.add_argument(
        "--min-cvss",
        type=float,
        default=0.0,
        help="Minimum CVSS base score (0.0-10.0).",
    )
    parser.add_argument(
        "--ransomware-only",
        action="store_true",
        help="Only include vulnerabilities with knownRansomwareCampaignUse == Known.",
    )
    parser.add_argument(
        "--kev-only",
        action="store_true",
        help="Exclude NVD-only CVEs not listed in the CISA KEV catalog.",
    )
    parser.add_argument(
        "--cwes",
        type=str,
        default="",
        help="Comma-separated CWE IDs (e.g. CWE-78,CWE-79).",
    )
    parser.add_argument(
        "--lookback-days",
        type=int,
        default=0,
        help="Filter records added/published within the last N days (0 = all dates).",
    )
    parser.add_argument(
        "--max-nvd-enrichments",
        type=int,
        default=5,
        help="Max individual NVD CVE lookups (0-25).",
    )
    parser.add_argument(
        "--max-nvd-pages",
        type=int,
        default=1,
        help="Max paginated NVD search API pages (1-5).",
    )
    parser.add_argument(
        "--max-output-items",
        type=int,
        default=25,
        help="Max prioritized vulnerabilities to emit (1-200).",
    )
    parser.add_argument(
        "--nvd-api-key",
        type=str,
        default="",
        help="Optional NIST NVD API key (or set NVD_API_KEY env var).",
    )
    parser.add_argument(
        "--max-budget-usd",
        type=float,
        default=None,
        help="Optional finite PPE budget cap in USD.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Stdout format for local CLI execution.",
    )
    parser.add_argument(
        "--output-json",
        type=str,
        default=None,
        help="Optional file path to write the full JSON report.",
    )
    parser.add_argument(
        "--output-md",
        type=str,
        default=None,
        help="Optional file path to write KEV_SECURITY_BRIEF.md.",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        help="Run as a JSON-RPC 2.0 stdio Model Context Protocol (MCP) server.",
    )
    return parser


def _config_from_cli_args(args: argparse.Namespace) -> RadarConfig:
    raw: Dict[str, Any] = {
        "query": args.query,
        "keywords": args.keywords,
        "cve_ids": args.cve_ids,
        "sources": args.sources,
        "vendors": args.vendors,
        "products": args.products,
        "severities": args.severities,
        "min_cvss_score": args.min_cvss,
        "ransomware_only": args.ransomware_only,
        "kev_only": args.kev_only,
        "cwes": args.cwes,
        "lookback_days": args.lookback_days,
        "max_nvd_enrichments": args.max_nvd_enrichments,
        "max_nvd_pages": args.max_nvd_pages,
        "max_output_items": args.max_output_items,
        "nvd_api_key": args.nvd_api_key,
    }
    if args.max_budget_usd is not None:
        raw["max_budget_usd"] = args.max_budget_usd

    return RadarConfig.from_input(
        raw,
        env_max_charge_usd=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
        env_nvd_api_key=os.environ.get("NVD_API_KEY"),
    )


def run_cli(
    argv: Optional[Sequence[str]] = None,
    engine: Optional[RadarEngine] = None,
) -> int:
    """Execute the standalone CLI or MCP stdio server."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.mcp:
        return run_mcp_stdio(engine=engine)

    config = _config_from_cli_args(args)
    active_engine = engine or RadarEngine()
    result = active_engine.run(config)
    summary = result.to_summary_dict()

    if args.output_json:
        out_json = Path(args.output_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(
            json.dumps(summary, indent=2, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )

    if args.output_md:
        out_md = Path(args.output_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(result.markdown_brief, encoding="utf-8")

    if args.format == "markdown":
        sys.stdout.write(result.markdown_brief)
    else:
        sys.stdout.write(json.dumps(summary, indent=2, ensure_ascii=True) + "\n")
    sys.stdout.flush()
    return 0


async def run_apify_actor() -> None:
    """Run inside the Apify platform runtime with PPE charging and Dataset/KV outputs."""
    from apify import Actor  # type: ignore[import-not-found]

    async with Actor:
        raw_input = await Actor.get_input() or {}
        config = RadarConfig.from_input(
            raw_input,
            env_max_charge_usd=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
            env_nvd_api_key=os.environ.get("NVD_API_KEY"),
        )
        engine = RadarEngine()
        result = await asyncio.to_thread(engine.run, config)

        charge_fn = getattr(Actor, "charge", None)
        if callable(charge_fn):
            for event_name, count in result.billing.get("events", {}).items():
                if count > 0:
                    try:
                        await charge_fn(event_name=event_name, count=int(count))
                    except Exception as exc:  # pragma: no cover - platform SDK fallback
                        Actor.log.warning(
                            f"PPE charge warning for {event_name} x{count}: {exc}"
                        )

        if result.vulnerabilities:
            await Actor.push_data([v.to_dict() for v in result.vulnerabilities])

        await Actor.set_value("OUTPUT", result.to_summary_dict())
        await Actor.set_value(
            "KEV_SECURITY_BRIEF.md",
            result.markdown_brief,
            content_type="text/markdown",
        )
        Actor.log.info(
            f"Completed CISA KEV & NVD Radar run: scanned={result.total_scanned}, "
            f"returned={result.total_returned}, total_usd={result.billing.get('total_usd')}"
        )


def _should_use_apify_runtime(argv: Sequence[str]) -> bool:
    if argv:
        return False
    if os.environ.get("APIFY_IS_AT_HOME", "").strip().lower() in ("1", "true", "yes"):
        return True
    try:
        import apify  # noqa: F401  # type: ignore[import-not-found]
    except ImportError:
        return False
    return bool(os.environ.get("APIFY_DEFAULT_KEY_VALUE_STORE_ID"))


def main(argv: Optional[Sequence[str]] = None) -> int:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    if _should_use_apify_runtime(effective_argv):
        asyncio.run(run_apify_actor())
        return 0
    return run_cli(effective_argv)


if __name__ == "__main__":
    raise SystemExit(main())
