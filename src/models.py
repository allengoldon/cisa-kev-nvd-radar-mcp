"""Data models and input normalization for CISA KEV & NVD CVE Security Intelligence Radar."""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

SUPPORTED_SOURCES: Tuple[str, ...] = ("cisa_kev", "nvd_cve")
SUPPORTED_SEVERITIES: Tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")

SOURCE_LABELS: Dict[str, str] = {
    "cisa_kev": "CISA Known Exploited Vulnerabilities (KEV)",
    "nvd_cve": "NIST NVD CVE 2.0 API",
}

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_CWE_ID_RE = re.compile(r"^(?:CWE-)?(\d+)$", re.IGNORECASE)


def _clean_string_list(value: Any) -> Tuple[str, ...]:
    """Normalize a list or comma-separated string into unique stripped strings."""
    if value is None:
        return ()
    items: Iterable[Any]
    if isinstance(value, str):
        items = value.split(",")
    elif isinstance(value, (list, tuple, set)):
        items = value
    else:
        return ()
    seen = set()
    cleaned: List[str] = []
    for raw in items:
        text = str(raw).strip()
        if not text:
            continue
        key = text.lower()
        if key not in seen:
            seen.add(key)
            cleaned.append(text)
    return tuple(cleaned)


def _normalize_cve_ids(value: Any) -> Tuple[str, ...]:
    raw_items = _clean_string_list(value)
    out: List[str] = []
    seen = set()
    for item in raw_items:
        norm = item.upper()
        if _CVE_ID_RE.match(norm) and norm not in seen:
            seen.add(norm)
            out.append(norm)
    return tuple(out)


def _normalize_cwes(value: Any) -> Tuple[str, ...]:
    raw_items = _clean_string_list(value)
    out: List[str] = []
    seen = set()
    for item in raw_items:
        m = _CWE_ID_RE.match(item.strip())
        norm = f"CWE-{m.group(1)}" if m else item.strip().upper()
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return tuple(out)


def _clamp_int(value: Any, default: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, parsed))


def _parse_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "y", "on"):
        return True
    if text in ("0", "false", "no", "n", "off"):
        return False
    return default


def parse_optional_budget_usd(value: Any) -> Optional[float]:
    """Parse an optional budget limit in USD safely.

    Returns ``None`` when unlimited, empty, non-finite (e.g., ``float('inf')``
    from Apify Unlimited budget runs), or non-positive.
    """
    if value is None or value == "":
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(parsed) or parsed <= 0.0:
        return None
    return parsed


@dataclass(frozen=True)
class RadarConfig:
    """Normalized execution configuration for a CISA KEV + NVD CVE intelligence scan."""

    query: str = ""
    keywords: Tuple[str, ...] = ()
    cve_ids: Tuple[str, ...] = ()
    sources: Tuple[str, ...] = SUPPORTED_SOURCES
    vendors: Tuple[str, ...] = ()
    products: Tuple[str, ...] = ()
    severities: Tuple[str, ...] = ()
    min_cvss_score: float = 0.0
    ransomware_only: bool = False
    kev_only: bool = False
    cwes: Tuple[str, ...] = ()
    lookback_days: int = 0
    max_nvd_enrichments: int = 5
    max_nvd_pages: int = 1
    max_output_items: int = 25
    nvd_api_key: str = ""
    max_budget_usd: Optional[float] = None
    timeout_seconds: float = 20.0

    @property
    def search_terms(self) -> Tuple[str, ...]:
        """Deduplicated search terms combining query and keywords."""
        terms: List[str] = []
        seen = set()
        if self.query.strip():
            q = self.query.strip()
            seen.add(q.lower())
            terms.append(q)
        for kw in self.keywords:
            k = kw.strip()
            if k and k.lower() not in seen:
                seen.add(k.lower())
                terms.append(k)
        return tuple(terms)

    @classmethod
    def from_input(
        cls,
        raw: Optional[Mapping[str, Any]] = None,
        env_max_charge_usd: Optional[str] = None,
        env_nvd_api_key: Optional[str] = None,
    ) -> "RadarConfig":
        """Build a validated RadarConfig from Apify camelCase or CLI snake_case dict."""
        data: Mapping[str, Any] = raw or {}

        query = str(data.get("query") or "").strip()
        keywords = _clean_string_list(data.get("keywords"))
        cve_ids = _normalize_cve_ids(data.get("cveIds", data.get("cve_ids")))

        raw_sources = _clean_string_list(data.get("sources"))
        if raw_sources:
            sources = tuple(
                s.lower() for s in raw_sources if s.lower() in SUPPORTED_SOURCES
            )
            if not sources:
                sources = SUPPORTED_SOURCES
        else:
            sources = SUPPORTED_SOURCES

        vendors = _clean_string_list(data.get("vendors"))
        products = _clean_string_list(data.get("products"))

        raw_sevs = _clean_string_list(data.get("severities"))
        severities = tuple(
            s.upper() for s in raw_sevs if s.upper() in SUPPORTED_SEVERITIES
        )

        raw_min_cvss = data.get("minCvssScore", data.get("min_cvss_score", 0.0))
        try:
            min_cvss_score = float(raw_min_cvss)
            if not math.isfinite(min_cvss_score) or min_cvss_score < 0.0:
                min_cvss_score = 0.0
            min_cvss_score = min(10.0, min_cvss_score)
        except (TypeError, ValueError):
            min_cvss_score = 0.0

        ransomware_only = _parse_bool(
            data.get("ransomwareOnly", data.get("ransomware_only")),
            default=False,
        )
        kev_only = _parse_bool(
            data.get("kevOnly", data.get("kev_only")),
            default=False,
        )
        cwes = _normalize_cwes(data.get("cwes"))

        lookback_days = _clamp_int(
            data.get("lookbackDays", data.get("lookback_days", 0)),
            default=0,
            minimum=0,
            maximum=3650,
        )
        max_nvd_enrichments = _clamp_int(
            data.get("maxNvdEnrichments", data.get("max_nvd_enrichments", 5)),
            default=5,
            minimum=0,
            maximum=25,
        )
        max_nvd_pages = _clamp_int(
            data.get("maxNvdPages", data.get("max_nvd_pages", 1)),
            default=1,
            minimum=1,
            maximum=5,
        )
        max_output_items = _clamp_int(
            data.get("maxOutputItems", data.get("max_output_items", 25)),
            default=25,
            minimum=1,
            maximum=200,
        )

        nvd_api_key = str(
            data.get("nvdApiKey", data.get("nvd_api_key")) or env_nvd_api_key or ""
        ).strip()

        explicit_usd = parse_optional_budget_usd(
            data.get("maxBudgetUsd", data.get("max_budget_usd"))
        )
        if explicit_usd is None:
            raw_cents = data.get("maxBudgetCents", data.get("max_budget_cents"))
            try:
                cents_val = int(raw_cents) if raw_cents is not None else 0
            except (TypeError, ValueError):
                cents_val = 0
            if cents_val > 0:
                explicit_usd = cents_val / 100.0

        env_usd = parse_optional_budget_usd(env_max_charge_usd)
        if explicit_usd is not None and env_usd is not None:
            max_budget_usd: Optional[float] = min(explicit_usd, env_usd)
        elif explicit_usd is not None:
            max_budget_usd = explicit_usd
        else:
            max_budget_usd = env_usd

        raw_timeout = data.get("timeoutSeconds", data.get("timeout_seconds", 20.0))
        try:
            timeout_seconds = float(raw_timeout)
            if not math.isfinite(timeout_seconds):
                timeout_seconds = 20.0
        except (TypeError, ValueError):
            timeout_seconds = 20.0
        timeout_seconds = max(3.0, min(60.0, timeout_seconds))

        return cls(
            query=query,
            keywords=keywords,
            cve_ids=cve_ids,
            sources=sources,
            vendors=vendors,
            products=products,
            severities=severities,
            min_cvss_score=min_cvss_score,
            ransomware_only=ransomware_only,
            kev_only=kev_only,
            cwes=cwes,
            lookback_days=lookback_days,
            max_nvd_enrichments=max_nvd_enrichments,
            max_nvd_pages=max_nvd_pages,
            max_output_items=max_output_items,
            nvd_api_key=nvd_api_key,
            max_budget_usd=max_budget_usd,
            timeout_seconds=timeout_seconds,
        )


@dataclass
class VulnerabilityRecord:
    """Unified, deduplicated CISA KEV + NVD CVE 2.0 vulnerability intelligence record."""

    cve_id: str
    sources: List[str] = field(default_factory=list)
    kev_listed: bool = False
    vendor: str = ""
    product: str = ""
    vulnerability_name: str = ""
    description: str = ""
    cvss_version: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_severity: str = "UNKNOWN"
    cvss_vector: str = ""
    attack_vector: str = ""
    ransomware_use: str = "Unknown"
    forensic_triage: str = ""
    date_added: Optional[str] = None
    due_date: Optional[str] = None
    days_until_due: Optional[int] = None
    is_overdue: bool = False
    required_action: str = ""
    published_date: Optional[str] = None
    last_modified_date: Optional[str] = None
    vuln_status: str = ""
    cwes: List[str] = field(default_factory=list)
    ssvc_exploitation: str = ""
    ssvc_automatable: str = ""
    ssvc_technical_impact: str = ""
    advisory_urls: List[str] = field(default_factory=list)
    nvd_url: str = ""
    matched_keywords: List[str] = field(default_factory=list)
    priority_score: float = 0.0
    remediation_priority: str = "P3_SCHEDULED"
    remediation_sla: str = "30d - Standard Patch Window"
    recommended_action: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SourceExecutionStat:
    """Per-source execution telemetry."""

    source: str
    source_name: str
    status: str
    requests_made: int = 0
    raw_records_scanned: int = 0
    matched_records: int = 0
    catalog_version: Optional[str] = None
    error: Optional[str] = None
    duration_ms: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RadarRunResult:
    """Complete output of a CISA KEV & NVD CVE Radar execution."""

    run_timestamp: str
    query_summary: Dict[str, Any]
    kev_catalog_meta: Dict[str, Any]
    total_scanned: int
    total_matched_before_dedup: int
    duplicates_removed: int
    total_returned: int
    budget_stopped: bool
    source_stats: List[SourceExecutionStat]
    billing: Dict[str, Any]
    vulnerabilities: List[VulnerabilityRecord]
    markdown_brief: str

    def to_summary_dict(self) -> Dict[str, Any]:
        tier_counts: Dict[str, int] = {
            "P0_EMERGENCY": 0,
            "P1_URGENT": 0,
            "P2_HIGH": 0,
            "P3_SCHEDULED": 0,
        }
        kev_count = 0
        ransomware_count = 0
        overdue_count = 0
        for v in self.vulnerabilities:
            tier_counts[v.remediation_priority] = (
                tier_counts.get(v.remediation_priority, 0) + 1
            )
            if v.kev_listed:
                kev_count += 1
            if v.ransomware_use.lower() == "known":
                ransomware_count += 1
            if v.is_overdue:
                overdue_count += 1

        return {
            "run_timestamp": self.run_timestamp,
            "query_summary": self.query_summary,
            "kev_catalog_meta": self.kev_catalog_meta,
            "total_scanned": self.total_scanned,
            "total_matched_before_dedup": self.total_matched_before_dedup,
            "duplicates_removed": self.duplicates_removed,
            "total_returned": self.total_returned,
            "kev_returned_count": kev_count,
            "ransomware_returned_count": ransomware_count,
            "overdue_returned_count": overdue_count,
            "priority_tier_counts": tier_counts,
            "budget_stopped": self.budget_stopped,
            "source_stats": [s.to_dict() for s in self.source_stats],
            "billing": self.billing,
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
        }
