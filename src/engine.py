"""Core orchestration, KEV+NVD correlation, priority scoring, and KEV_SECURITY_BRIEF.md generator."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from src.billing import (
    BillingLedger,
    EVENT_ACTOR_START,
    EVENT_CVE_PRIORITY_TRIAGED,
    EVENT_KEV_FEED_SYNCED,
    EVENT_NVD_CVE_QUERIED,
)
from src.fetcher import FetchError, SafeHttpFetcher
from src.models import (
    RadarConfig,
    RadarRunResult,
    SOURCE_LABELS,
    SourceExecutionStat,
    VulnerabilityRecord,
)
from src.sources import (
    fetch_cisa_kev_catalog,
    fetch_nvd_cve_by_id,
    fetch_nvd_cve_pages,
    filter_vulnerability,
    format_utc_iso,
    merge_vulnerability_records,
    parse_date_utc,
)


def _severity_fallback_points(severity: str) -> float:
    sev = severity.upper()
    if sev == "CRITICAL":
        return 23.0
    if sev == "HIGH":
        return 18.0
    if sev == "MEDIUM":
        return 11.0
    if sev == "LOW":
        return 5.0
    return 10.0  # UNKNOWN KEV baseline until NVD enriches CVSS


def score_and_prioritize_vulnerability(
    record: VulnerabilityRecord,
    now: datetime,
) -> VulnerabilityRecord:
    """Compute deterministic 0-100 remediation priority score, SLA, and action guidance."""
    days_until_due: Optional[int] = None
    is_overdue = False
    if record.due_date:
        due_dt = parse_date_utc(record.due_date)
        if due_dt is not None:
            due_day = due_dt.date()
            today = now.date()
            days_until_due = (due_day - today).days
            is_overdue = days_until_due < 0

    record.days_until_due = days_until_due
    record.is_overdue = is_overdue

    # 1. Active exploitation signal (up to 35 pts)
    exploit_pts = 0.0
    if record.kev_listed:
        exploit_pts += 30.0
    if record.ssvc_exploitation == "active":
        exploit_pts += 5.0
    elif record.ssvc_exploitation == "poc":
        exploit_pts += 2.0
    if record.forensic_triage.lower() == "yes":
        exploit_pts = min(35.0, exploit_pts + 3.0)

    # 2. Ransomware campaign linkage (up to 20 pts)
    ransomware_pts = 20.0 if record.ransomware_use.lower() == "known" else 0.0

    # 3. CVSS severity / base score (up to 25 pts)
    if record.cvss_score is not None:
        cvss_pts = min(25.0, max(0.0, (record.cvss_score / 10.0) * 25.0))
    else:
        cvss_pts = _severity_fallback_points(record.cvss_severity)

    # 4. Attack surface / vector / SSVC automatable (up to 10 pts)
    surface_pts = 0.0
    vec = record.cvss_vector.upper()
    if record.attack_vector == "NETWORK" or "AV:N" in vec:
        surface_pts += 4.0
    elif record.attack_vector == "ADJACENT_NETWORK" or "AV:A" in vec:
        surface_pts += 2.0
    if "AC:L" in vec:
        surface_pts += 2.0
    if "PR:N" in vec or "AU:N" in vec:
        surface_pts += 2.0
    if "UI:N" in vec or record.ssvc_automatable == "yes":
        surface_pts += 2.0
    surface_pts = min(10.0, surface_pts)

    # 5. Deadline urgency & recency (up to 10 pts)
    urgency_pts = 0.0
    if is_overdue:
        urgency_pts = 10.0
    elif days_until_due is not None:
        if days_until_due <= 7:
            urgency_pts = 9.0
        elif days_until_due <= 21:
            urgency_pts = 7.0
        else:
            urgency_pts = 4.0
    else:
        ref_dt = parse_date_utc(record.date_added) or parse_date_utc(record.published_date)
        if ref_dt is not None:
            age_days = max(0, (now - ref_dt).days)
            if age_days <= 14:
                urgency_pts = 8.0
            elif age_days <= 45:
                urgency_pts = 5.0
            else:
                urgency_pts = 2.0

    total = round(min(100.0, exploit_pts + ransomware_pts + cvss_pts + surface_pts + urgency_pts), 1)
    record.priority_score = total

    # Deterministic remediation tier & SLA
    is_ransomware = record.ransomware_use.lower() == "known"
    is_critical = (record.cvss_score is not None and record.cvss_score >= 9.0) or record.cvss_severity == "CRITICAL"

    if (record.kev_listed and (is_ransomware or is_overdue or (days_until_due is not None and days_until_due <= 7) or is_critical)) or total >= 75.0:
        record.remediation_priority = "P0_EMERGENCY"
        record.remediation_sla = "24h - Emergency Patch / Isolate Exposed Assets"
    elif record.kev_listed or total >= 55.0 or (is_critical and record.attack_vector == "NETWORK"):
        record.remediation_priority = "P1_URGENT"
        record.remediation_sla = "72h - Urgent Patch & Threat Hunt"
    elif total >= 35.0 or record.cvss_severity == "HIGH":
        record.remediation_priority = "P2_HIGH"
        record.remediation_sla = "7d - High Priority Patch Cycle"
    else:
        record.remediation_priority = "P3_SCHEDULED"
        record.remediation_sla = "30d - Standard Patch Window"

    if record.required_action:
        record.recommended_action = record.required_action
    elif record.kev_listed:
        record.recommended_action = "Apply vendor patch immediately per CISA KEV directive or isolate affected service."
    else:
        record.recommended_action = "Validate asset exposure against affected versions, apply vendor security update, and monitor perimeter/supply-chain telemetry."

    return record


def deduplicate_and_merge_records(
    records: Sequence[VulnerabilityRecord],
) -> Tuple[List[VulnerabilityRecord], int]:
    """Collapse duplicate CVE IDs while merging KEV and NVD intelligence."""
    merged: Dict[str, VulnerabilityRecord] = {}
    removed = 0
    for rec in records:
        key = rec.cve_id.strip().upper()
        existing = merged.get(key)
        if existing is None:
            merged[key] = rec
        else:
            removed += 1
            merged[key] = merge_vulnerability_records(existing, rec)
    return list(merged.values()), removed


def build_kev_security_brief(
    run_timestamp: str,
    config: RadarConfig,
    kev_catalog_meta: Dict[str, Any],
    source_stats: Sequence[SourceExecutionStat],
    vulnerabilities: Sequence[VulnerabilityRecord],
    billing: Dict[str, Any],
    duplicates_removed: int,
) -> str:
    """Render an executive Markdown remediation brief (KEV_SECURITY_BRIEF.md)."""
    kev_count = sum(1 for v in vulnerabilities if v.kev_listed)
    ransom_count = sum(1 for v in vulnerabilities if v.ransomware_use.lower() == "known")
    overdue_count = sum(1 for v in vulnerabilities if v.is_overdue)
    p0_count = sum(1 for v in vulnerabilities if v.remediation_priority == "P0_EMERGENCY")
    p1_count = sum(1 for v in vulnerabilities if v.remediation_priority == "P1_URGENT")

    lines: List[str] = [
        "# CISA KEV & NVD CVE Security Remediation Brief (`KEV_SECURITY_BRIEF.md`)",
        "",
        f"- **Generated (UTC):** `{run_timestamp}`",
        f"- **Sources:** `{', '.join(config.sources)}`",
        f"- **Filters:** Vendors=`{', '.join(config.vendors) or 'ALL'}` | Products=`{', '.join(config.products) or 'ALL'}` | Severities=`{', '.join(config.severities) or 'ALL'}` | RansomwareOnly=`{config.ransomware_only}` | KevOnly=`{config.kev_only}`",
        f"- **Returned Vulnerabilities:** `{len(vulnerabilities)}` (CISA KEV: `{kev_count}`, Ransomware-Linked: `{ransom_count}`, Overdue BOD: `{overdue_count}`, Deduplicated: `{duplicates_removed}`)",
        f"- **Priority Breakdown:** `P0_EMERGENCY={p0_count}` | `P1_URGENT={p1_count}`",
        f"- **PPE Billing Summary:** `${billing.get('total_usd', 0.0):.6f} USD` (budget stopped: `{billing.get('budget_stopped', False)}`)",
    ]
    if kev_catalog_meta:
        lines.append(
            f"- **CISA KEV Catalog:** `v{kev_catalog_meta.get('catalog_version') or 'N/A'}` "
            f"(Released: `{kev_catalog_meta.get('date_released') or 'N/A'}`, Total Active KEVs: `{kev_catalog_meta.get('catalog_count', 0)}`)"
        )

    lines.extend(
        [
            "",
            "## Source Coverage",
            "",
            "| Source | Status | Requests | Raw Scanned | Matched | Duration (ms) |",
            "| --- | --- | ---: | ---: | ---: | ---: |",
        ]
    )
    for stat in source_stats:
        err_suffix = f" ({stat.error[:60]})" if stat.error else ""
        lines.append(
            f"| {stat.source_name} | {stat.status}{err_suffix} | {stat.requests_made} | "
            f"{stat.raw_records_scanned} | {stat.matched_records} | {stat.duration_ms} |"
        )

    lines.extend(["", "## Remediation Priority Matrix", ""])
    if not vulnerabilities:
        lines.append(
            "_No matching vulnerabilities found for the configured filters. "
            "Try clearing vendor/product filters, lowering minCvssScore, or disabling ransomwareOnly._"
        )
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| # | Score | Priority | CVE ID | KEV | Ransomware | CVSS | Vendor / Product | Due Date (Days) | SLA |",
            "| ---: | ---: | --- | --- | --- | --- | ---: | --- | --- | --- |",
        ]
    )
    for idx, v in enumerate(vulnerabilities, start=1):
        cvss_str = f"{v.cvss_score:.1f} ({v.cvss_severity})" if v.cvss_score is not None else v.cvss_severity
        vp_str = f"{v.vendor or 'N/A'} / {v.product or 'N/A'}".replace("|", "/")
        if v.due_date:
            due_str = f"{v.due_date} ({v.days_until_due}d)" if v.days_until_due is not None else v.due_date
        else:
            due_str = "N/A"
        lines.append(
            f"| {idx} | {v.priority_score:.1f} | `{v.remediation_priority}` | [{v.cve_id}]({v.nvd_url}) | "
            f"{'YES' if v.kev_listed else 'no'} | {v.ransomware_use} | {cvss_str} | {vp_str} | {due_str} | {v.remediation_sla} |"
        )

    lines.extend(["", "## Remediation Action Cards (Top 15)", ""])
    for idx, v in enumerate(vulnerabilities[:15], start=1):
        cvss_detail = (
            f"{v.cvss_score:.1f} ({v.cvss_severity}, v{v.cvss_version or '?'}, `{v.cvss_vector or 'n/a'}`)"
            if v.cvss_score is not None
            else f"{v.cvss_severity} (not enriched from NVD)"
        )
        cwe_str = ", ".join(v.cwes) if v.cwes else "n/a"
        ssvc_str = (
            f"exploitation={v.ssvc_exploitation or 'n/a'}, automatable={v.ssvc_automatable or 'n/a'}, impact={v.ssvc_technical_impact or 'n/a'}"
            if (v.ssvc_exploitation or v.ssvc_automatable or v.ssvc_technical_impact)
            else "n/a"
        )
        lines.extend(
            [
                f"### {idx}. {v.cve_id} — {v.vulnerability_name or v.product or 'Vulnerability Advisory'}",
                f"- **Priority / SLA:** `{v.remediation_priority}` (`{v.priority_score:.1f}/100`) — **{v.remediation_sla}**",
                f"- **Vendor / Product:** {v.vendor or 'Unknown'} / {v.product or 'Unknown'}",
                f"- **CISA KEV:** `{'YES' if v.kev_listed else 'NO'}` | **Ransomware Use:** `{v.ransomware_use}` | **Date Added:** `{v.date_added or 'N/A'}` | **Due Date:** `{v.due_date or 'N/A'}` (`overdue={v.is_overdue}`)",
                f"- **CVSS:** {cvss_detail}",
                f"- **SSVC:** {ssvc_str} | **CWEs:** `{cwe_str}`",
                f"- **Description:** {v.description}",
                f"- **Required / Recommended Action:** {v.recommended_action}",
                f"- **References:** {', '.join(v.advisory_urls[:4])}",
                "",
            ]
        )

    lines.extend(
        [
            "## DevSecOps Matrix Integration",
            "",
            "- **Supply Chain Correlation (`package-supply-chain-intel-mcp`):** Cross-check affected open-source packages and CVEs against npm/PyPI OSV telemetry.",
            "- **Perimeter Exposure Audit (`domain-tls-dns-security-mcp`):** Audit internet-facing domains (TLS posture, HSTS, CSP, DNSSEC/CAA) hosting internet-exposed services impacted by `P0_EMERGENCY` / `P1_URGENT` CVEs.",
        ]
    )

    return "\n".join(lines).rstrip() + "\n"


class RadarEngine:
    """Coordinates CISA KEV + NVD CVE 2.0 polling, PPE billing, scoring, and brief generation."""

    def __init__(
        self,
        fetcher: Optional[SafeHttpFetcher] = None,
        now_provider: Optional[Callable[[], datetime]] = None,
        charge_callback: Optional[Callable[[str, int], None]] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._fetcher = fetcher
        self._now_provider = now_provider or (lambda: datetime.now(timezone.utc))
        self._charge_callback = charge_callback
        self._sleep = sleep_fn

    def run(self, config: RadarConfig) -> RadarRunResult:
        now = self._now_provider().astimezone(timezone.utc)
        run_timestamp = format_utc_iso(now) or ""
        fetcher = self._fetcher or SafeHttpFetcher(
            timeout_seconds=config.timeout_seconds,
            sleep_fn=self._sleep,
        )
        ledger = BillingLedger(
            max_budget_usd=config.max_budget_usd,
            charge_callback=self._charge_callback,
        )

        source_stats: List[SourceExecutionStat] = []
        kev_catalog_meta: Dict[str, Any] = {}
        collected_records: List[VulnerabilityRecord] = []
        kev_by_cve: Dict[str, VulnerabilityRecord] = {}
        total_scanned = 0

        if not ledger.charge(EVENT_ACTOR_START, 1):
            for src in config.sources:
                source_stats.append(
                    SourceExecutionStat(
                        source=src,
                        source_name=SOURCE_LABELS.get(src, src),
                        status="budget_stopped",
                        error="Budget exhausted before actor start.",
                    )
                )
            billing_dict = ledger.to_dict()
            brief = build_kev_security_brief(
                run_timestamp, config, {}, source_stats, [], billing_dict, 0
            )
            return RadarRunResult(
                run_timestamp=run_timestamp,
                query_summary=self._query_summary(config),
                kev_catalog_meta={},
                total_scanned=0,
                total_matched_before_dedup=0,
                duplicates_removed=0,
                total_returned=0,
                budget_stopped=True,
                source_stats=source_stats,
                billing=billing_dict,
                vulnerabilities=[],
                markdown_brief=brief,
            )

        kev_pre_matched: List[VulnerabilityRecord] = []

        # 1. CISA KEV catalog sync & pre-filtering
        if "cisa_kev" in config.sources:
            t0 = time.monotonic()
            kev_stat = SourceExecutionStat(
                source="cisa_kev",
                source_name=SOURCE_LABELS["cisa_kev"],
                status="ok",
            )
            try:
                if not ledger.can_afford(EVENT_KEV_FEED_SYNCED, 1):
                    ledger.charge(EVENT_KEV_FEED_SYNCED, 1)
                    kev_stat.status = "budget_stopped"
                    kev_stat.error = "Budget exhausted before CISA KEV feed sync."
                else:
                    kev_catalog_meta, kev_records = fetch_cisa_kev_catalog(fetcher.get_json)
                    ledger.charge(EVENT_KEV_FEED_SYNCED, 1)
                    kev_stat.requests_made = 1
                    kev_stat.raw_records_scanned = len(kev_records)
                    kev_stat.catalog_version = kev_catalog_meta.get("catalog_version") or None
                    total_scanned += len(kev_records)

                    for rec in kev_records:
                        kev_by_cve[rec.cve_id] = rec
                        ok, matched_kws = filter_vulnerability(
                            rec, config, now, apply_cvss_filters=False
                        )
                        if ok:
                            rec.matched_keywords = matched_kws
                            kev_pre_matched.append(rec)
                            collected_records.append(rec)
                    kev_stat.matched_records = len(kev_pre_matched)
            except FetchError as exc:
                kev_stat.status = "error"
                kev_stat.error = str(exc)
            except Exception as exc:  # pragma: no cover - defensive degradation
                kev_stat.status = "error"
                kev_stat.error = f"Unexpected CISA KEV parse error: {exc}"
            kev_stat.duration_ms = int((time.monotonic() - t0) * 1000)
            source_stats.append(kev_stat)

        # 2. NVD CVE 2.0 enrichment & search
        if "nvd_cve" in config.sources:
            t0 = time.monotonic()
            nvd_stat = SourceExecutionStat(
                source="nvd_cve",
                source_name=SOURCE_LABELS["nvd_cve"],
                status="ok",
            )
            nvd_requests_done = 0

            def _can_afford_nvd() -> bool:
                if ledger.can_afford(EVENT_NVD_CVE_QUERIED, 1):
                    return True
                ledger.charge(EVENT_NVD_CVE_QUERIED, 1)
                return False

            def _charge_nvd() -> None:
                ledger.charge(EVENT_NVD_CVE_QUERIED, 1)

            def _pace_nvd() -> None:
                nonlocal nvd_requests_done
                if nvd_requests_done > 0:
                    if config.nvd_api_key:
                        self._sleep(0.6)
                    elif nvd_requests_done >= 4:
                        # NVD unauthenticated limit: 5 requests per rolling 30 seconds
                        self._sleep(6.2)
                nvd_requests_done += 1

            try:
                seen_nvd_cves = set()
                nvd_matched_here = 0

                # 2a. Explicit CVE ID lookups take highest priority
                if config.cve_ids:
                    for cve_id in config.cve_ids[: config.max_nvd_enrichments]:
                        if not _can_afford_nvd():
                            nvd_stat.status = "budget_stopped"
                            break
                        _pace_nvd()
                        rec = fetch_nvd_cve_by_id(
                            cve_id, fetcher.get_json, api_key=config.nvd_api_key
                        )
                        _charge_nvd()
                        nvd_stat.requests_made += 1
                        if rec is not None:
                            nvd_stat.raw_records_scanned += 1
                            total_scanned += 1
                            seen_nvd_cves.add(rec.cve_id)
                            collected_records.append(rec)
                            nvd_matched_here += 1
                else:
                    # 2b. Search NVD CVE 2.0 when user wants non-KEV search or broad CVE search
                    should_search_nvd = (
                        not config.kev_only
                        and (
                            "cisa_kev" not in config.sources
                            or bool(config.query or config.keywords or config.vendors or config.products or config.severities or config.cwes)
                        )
                    )
                    if should_search_nvd:
                        nvd_records, pages, scanned, b_stopped = fetch_nvd_cve_pages(
                            config=config,
                            now=now,
                            fetch_json=fetcher.get_json,
                            can_afford_query=_can_afford_nvd,
                            on_query_charged=_charge_nvd,
                            before_nvd_request=_pace_nvd,
                        )
                        nvd_stat.requests_made += pages
                        nvd_stat.raw_records_scanned += scanned
                        total_scanned += scanned
                        if b_stopped:
                            nvd_stat.status = "budget_stopped"
                        for rec in nvd_records:
                            # Cross-enrich with CISA KEV catalog if already synced
                            if rec.cve_id in kev_by_cve:
                                rec = merge_vulnerability_records(kev_by_cve[rec.cve_id], rec)
                            seen_nvd_cves.add(rec.cve_id)
                            collected_records.append(rec)
                            nvd_matched_here += 1

                    # 2c. Targeted NVD CVSS/SSVC enrichment for top KEV matches not yet fetched
                    if config.max_nvd_enrichments > 0 and kev_pre_matched and nvd_stat.status != "budget_stopped":
                        # Prioritize ransomware-linked & newest KEV entries for CVSS enrichment
                        candidates = sorted(
                            kev_pre_matched,
                            key=lambda r: (
                                0 if r.ransomware_use.lower() == "known" else 1,
                                0 if r.forensic_triage.lower() == "yes" else 1,
                                -(parse_date_utc(r.date_added).timestamp() if parse_date_utc(r.date_added) else 0.0),
                                r.cve_id,
                            ),
                        )
                        enriched = 0
                        for kev_rec in candidates:
                            if enriched >= config.max_nvd_enrichments:
                                break
                            if kev_rec.cve_id in seen_nvd_cves:
                                continue
                            if not _can_afford_nvd():
                                nvd_stat.status = "budget_stopped"
                                break
                            _pace_nvd()
                            nvd_rec = fetch_nvd_cve_by_id(
                                kev_rec.cve_id, fetcher.get_json, api_key=config.nvd_api_key
                            )
                            _charge_nvd()
                            nvd_stat.requests_made += 1
                            enriched += 1
                            if nvd_rec is not None:
                                nvd_stat.raw_records_scanned += 1
                                total_scanned += 1
                                seen_nvd_cves.add(nvd_rec.cve_id)
                                collected_records.append(nvd_rec)
                                nvd_matched_here += 1

                nvd_stat.matched_records = nvd_matched_here
            except FetchError as exc:
                nvd_stat.status = "error"
                nvd_stat.error = str(exc)
            except Exception as exc:  # pragma: no cover - defensive degradation
                nvd_stat.status = "error"
                nvd_stat.error = f"Unexpected NVD API error: {exc}"
            nvd_stat.duration_ms = int((time.monotonic() - t0) * 1000)
            source_stats.append(nvd_stat)

        # 3. Merge/deduplicate by CVE ID first so KEV + NVD fields unite before final CVSS filtering
        merged_records, duplicates_removed = deduplicate_and_merge_records(collected_records)

        # 4. Final filter (including CVSS severity & minCvssScore) and priority scoring
        final_matched: List[VulnerabilityRecord] = []
        for rec in merged_records:
            ok, kws = filter_vulnerability(rec, config, now, apply_cvss_filters=True)
            if ok:
                if kws:
                    rec.matched_keywords = kws
                score_and_prioritize_vulnerability(rec, now)
                final_matched.append(rec)

        total_matched_before_dedup = len(collected_records)

        # Sort by descending priority_score, KEV listed, ransomware known, CVSS score, CVE ID
        final_matched.sort(
            key=lambda v: (
                -v.priority_score,
                0 if v.kev_listed else 1,
                0 if v.ransomware_use.lower() == "known" else 1,
                -(v.cvss_score if v.cvss_score is not None else -1.0),
                v.cve_id,
            )
        )

        # 5. Emit up to max_output_items while honoring finite PPE budget caps
        emitted: List[VulnerabilityRecord] = []
        for rec in final_matched[: config.max_output_items]:
            if not ledger.charge(EVENT_CVE_PRIORITY_TRIAGED, 1):
                break
            emitted.append(rec)

        billing_dict = ledger.to_dict()
        brief = build_kev_security_brief(
            run_timestamp=run_timestamp,
            config=config,
            kev_catalog_meta=kev_catalog_meta,
            source_stats=source_stats,
            vulnerabilities=emitted,
            billing=billing_dict,
            duplicates_removed=duplicates_removed,
        )

        return RadarRunResult(
            run_timestamp=run_timestamp,
            query_summary=self._query_summary(config),
            kev_catalog_meta=kev_catalog_meta,
            total_scanned=total_scanned,
            total_matched_before_dedup=total_matched_before_dedup,
            duplicates_removed=duplicates_removed,
            total_returned=len(emitted),
            budget_stopped=ledger.budget_stopped,
            source_stats=source_stats,
            billing=billing_dict,
            vulnerabilities=emitted,
            markdown_brief=brief,
        )

    @staticmethod
    def _query_summary(config: RadarConfig) -> Dict[str, Any]:
        return {
            "query": config.query,
            "keywords": list(config.keywords),
            "cve_ids": list(config.cve_ids),
            "sources": list(config.sources),
            "vendors": list(config.vendors),
            "products": list(config.products),
            "severities": list(config.severities),
            "min_cvss_score": config.min_cvss_score,
            "ransomware_only": config.ransomware_only,
            "kev_only": config.kev_only,
            "cwes": list(config.cwes),
            "lookback_days": config.lookback_days,
            "max_nvd_enrichments": config.max_nvd_enrichments,
            "max_nvd_pages": config.max_nvd_pages,
            "max_output_items": config.max_output_items,
            "max_budget_usd": config.max_budget_usd,
        }
