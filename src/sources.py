"""Official CISA KEV & NIST NVD CVE 2.0 API adapters, parsers, and filters."""

from __future__ import annotations

import re
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from src.models import RadarConfig, VulnerabilityRecord

CISA_KEV_URL: str = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
NVD_CVE_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"

_URL_RE = re.compile(r"https?://[^\s;,<>\"')]+", re.IGNORECASE)
_CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)


def parse_date_utc(raw: Optional[str]) -> Optional[datetime]:
    """Parse ISO-8601 or YYYY-MM-DD timestamps into timezone-aware UTC datetimes."""
    if not raw:
        return None
    text = str(raw).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
            try:
                dt = datetime.strptime(text[:26], fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_utc_iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _format_nvd_timestamp(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _extract_urls(text: str, limit: int = 8) -> List[str]:
    urls: List[str] = []
    seen = set()
    for match in _URL_RE.findall(text or ""):
        cleaned = match.rstrip(".,)")
        if cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
            if len(urls) >= limit:
                break
    return urls


def _dedup_list(items: Iterable[str], limit: int = 12) -> List[str]:
    out: List[str] = []
    seen = set()
    for item in items:
        text = str(item).strip()
        if not text:
            continue
        key = text.lower()
        if key not in seen:
            seen.add(key)
            out.append(text)
            if len(out) >= limit:
                break
    return out


def _nvd_url_for_cve(cve_id: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{urllib.parse.quote(cve_id)}"


def parse_cisa_kev_catalog(
    payload: Mapping[str, Any],
) -> Tuple[Dict[str, Any], List[VulnerabilityRecord]]:
    """Parse the official CISA Known Exploited Vulnerabilities JSON feed."""
    if not isinstance(payload, Mapping):
        raise ValueError("CISA KEV payload must be a JSON object.")

    vulns_raw = payload.get("vulnerabilities")
    if not isinstance(vulns_raw, list):
        raise ValueError("CISA KEV payload missing 'vulnerabilities' array.")

    meta = {
        "title": str(payload.get("title") or "CISA Catalog of Known Exploited Vulnerabilities"),
        "catalog_version": str(payload.get("catalogVersion") or ""),
        "date_released": str(payload.get("dateReleased") or ""),
        "catalog_count": int(payload.get("count") or len(vulns_raw)),
    }

    records: List[VulnerabilityRecord] = []
    for item in vulns_raw:
        if not isinstance(item, Mapping):
            continue
        cve_id = str(item.get("cveID") or "").strip().upper()
        if not cve_id:
            continue

        vendor = str(item.get("vendorProject") or "").strip()
        product = str(item.get("product") or "").strip()
        vuln_name = str(item.get("vulnerabilityName") or "").strip()
        short_desc = str(item.get("shortDescription") or "").strip()
        required_action = str(item.get("requiredAction") or "").strip()
        date_added = str(item.get("dateAdded") or "").strip() or None
        due_date = str(item.get("dueDate") or "").strip() or None
        ransomware_raw = str(item.get("knownRansomwareCampaignUse") or "Unknown").strip()
        if ransomware_raw.lower() == "known":
            ransomware_use = "Known"
        elif ransomware_raw.lower() == "unknown":
            ransomware_use = "Unknown"
        else:
            ransomware_use = ransomware_raw or "Unknown"

        forensic_triage = str(item.get("forensicTriage") or "").strip()
        notes = str(item.get("notes") or "").strip()
        advisory_urls = _extract_urls(notes, limit=8)
        nvd_url = _nvd_url_for_cve(cve_id)
        if nvd_url not in advisory_urls:
            advisory_urls.append(nvd_url)

        cwes_raw = item.get("cwes") if isinstance(item.get("cwes"), list) else []
        cwes = _dedup_list(
            [str(c).strip().upper() for c in cwes_raw if _CWE_RE.search(str(c))],
            limit=8,
        )

        records.append(
            VulnerabilityRecord(
                cve_id=cve_id,
                sources=["cisa_kev"],
                kev_listed=True,
                vendor=vendor,
                product=product,
                vulnerability_name=vuln_name,
                description=short_desc,
                ransomware_use=ransomware_use,
                forensic_triage=forensic_triage,
                date_added=date_added,
                due_date=due_date,
                required_action=required_action,
                cwes=cwes,
                advisory_urls=advisory_urls[:8],
                nvd_url=nvd_url,
            )
        )

    return meta, records


def _extract_cvss_from_metrics(
    metrics: Mapping[str, Any],
) -> Tuple[Optional[str], Optional[float], str, str, str]:
    """Select the highest-priority CVSS metric (v4.0 > v3.1 > v3.0 > v2.0, Primary first)."""
    order = (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    )
    for key, version_label in order:
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        sorted_entries = sorted(
            [e for e in entries if isinstance(e, Mapping)],
            key=lambda e: 0 if str(e.get("type") or "").lower() == "primary" else 1,
        )
        for entry in sorted_entries:
            cvss_data = entry.get("cvssData")
            if not isinstance(cvss_data, Mapping):
                continue
            raw_score = cvss_data.get("baseScore")
            try:
                score = float(raw_score) if raw_score is not None else None
            except (TypeError, ValueError):
                score = None
            severity = str(
                cvss_data.get("baseSeverity") or entry.get("baseSeverity") or "UNKNOWN"
            ).strip().upper()
            vector = str(cvss_data.get("vectorString") or "").strip()
            attack_vector = str(
                cvss_data.get("attackVector") or cvss_data.get("accessVector") or ""
            ).strip().upper()
            version = str(cvss_data.get("version") or version_label).strip()
            return version, score, severity or "UNKNOWN", vector, attack_vector
    return None, None, "UNKNOWN", "", ""


def _extract_ssvc(metrics: Mapping[str, Any]) -> Tuple[str, str, str]:
    entries = metrics.get("ssvcV203")
    if not isinstance(entries, list) or not entries:
        return "", "", ""
    exploitation = ""
    automatable = ""
    technical_impact = ""
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        ssvc = entry.get("ssvcData")
        if not isinstance(ssvc, Mapping):
            continue
        for opt in ssvc.get("options") or []:
            if not isinstance(opt, Mapping):
                continue
            if "exploitation" in opt and not exploitation:
                exploitation = str(opt["exploitation"]).strip().lower()
            if "automatable" in opt and not automatable:
                automatable = str(opt["automatable"]).strip().lower()
            if "technicalImpact" in opt and not technical_impact:
                technical_impact = str(opt["technicalImpact"]).strip().lower()
    return exploitation, automatable, technical_impact


def _humanize_cpe_token(token: str) -> str:
    cleaned = urllib.parse.unquote(token).replace("_", " ").strip()
    if cleaned in ("*", "-", "n/a", ""):
        return ""
    return cleaned


def _extract_vendor_product_from_nvd(cve: Mapping[str, Any]) -> Tuple[str, str]:
    vendors: List[str] = []
    products: List[str] = []

    affected_blocks = cve.get("affected")
    if isinstance(affected_blocks, list):
        for block in affected_blocks:
            if not isinstance(block, Mapping):
                continue
            for row in block.get("affectedData") or []:
                if not isinstance(row, Mapping):
                    continue
                v = str(row.get("vendor") or "").strip()
                p = str(row.get("product") or row.get("packageName") or "").strip()
                if v and v.lower() != "n/a":
                    vendors.append(v)
                if p and p.lower() != "n/a":
                    products.append(p)

    if not vendors or not products:
        configs = cve.get("configurations")
        if isinstance(configs, list):
            for cfg in configs:
                if not isinstance(cfg, Mapping):
                    continue
                for node in cfg.get("nodes") or []:
                    if not isinstance(node, Mapping):
                        continue
                    for match in node.get("cpeMatch") or []:
                        if not isinstance(match, Mapping):
                            continue
                        criteria = str(match.get("criteria") or "")
                        parts = criteria.split(":")
                        # cpe:2.3:part:vendor:product:...
                        if len(parts) >= 5 and parts[0] == "cpe":
                            v = _humanize_cpe_token(parts[3])
                            p = _humanize_cpe_token(parts[4])
                            if v:
                                vendors.append(v)
                            if p:
                                products.append(p)

    return (
        ", ".join(_dedup_list(vendors, limit=3)),
        ", ".join(_dedup_list(products, limit=4)),
    )


def parse_nvd_cve_item(item: Mapping[str, Any]) -> Optional[VulnerabilityRecord]:
    """Parse a single NVD CVE 2.0 vulnerability item into VulnerabilityRecord."""
    cve = item.get("cve") if isinstance(item.get("cve"), Mapping) else item
    if not isinstance(cve, Mapping):
        return None

    cve_id = str(cve.get("id") or "").strip().upper()
    if not cve_id:
        return None

    descriptions = cve.get("descriptions") or []
    desc_en = ""
    desc_any = ""
    if isinstance(descriptions, list):
        for d in descriptions:
            if not isinstance(d, Mapping):
                continue
            val = str(d.get("value") or "").strip()
            lang = str(d.get("lang") or "").lower()
            if lang == "en" and val:
                desc_en = val
                break
            if val and not desc_any:
                desc_any = val
    description = desc_en or desc_any

    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), Mapping) else {}
    cvss_ver, cvss_score, cvss_sev, cvss_vec, attack_vec = _extract_cvss_from_metrics(metrics)
    ssvc_exp, ssvc_auto, ssvc_imp = _extract_ssvc(metrics)

    cwes_found: List[str] = []
    for w in cve.get("weaknesses") or []:
        if not isinstance(w, Mapping):
            continue
        for desc in w.get("description") or []:
            if not isinstance(desc, Mapping):
                continue
            val = str(desc.get("value") or "").strip()
            if val.upper().startswith("CWE-"):
                cwes_found.append(val.upper())
    cwes = _dedup_list(cwes_found, limit=8)

    refs_raw = cve.get("references") or []
    advisory_urls = _dedup_list(
        [
            str(r.get("url") or "").strip()
            for r in refs_raw
            if isinstance(r, Mapping) and str(r.get("url") or "").startswith("http")
        ],
        limit=8,
    )
    nvd_url = _nvd_url_for_cve(cve_id)
    if nvd_url not in advisory_urls:
        advisory_urls.append(nvd_url)

    vendor, product = _extract_vendor_product_from_nvd(cve)

    cisa_add = str(cve.get("cisaExploitAdd") or "").strip() or None
    cisa_due = str(cve.get("cisaActionDue") or "").strip() or None
    cisa_req = str(cve.get("cisaRequiredAction") or "").strip()
    cisa_name = str(cve.get("cisaVulnerabilityName") or "").strip()
    kev_listed = bool(cisa_add)

    return VulnerabilityRecord(
        cve_id=cve_id,
        sources=["nvd_cve"],
        kev_listed=kev_listed,
        vendor=vendor,
        product=product,
        vulnerability_name=cisa_name,
        description=description,
        cvss_version=cvss_ver,
        cvss_score=cvss_score,
        cvss_severity=cvss_sev,
        cvss_vector=cvss_vec,
        attack_vector=attack_vec,
        ransomware_use="Unknown",
        date_added=cisa_add,
        due_date=cisa_due,
        required_action=cisa_req,
        published_date=str(cve.get("published") or "").strip() or None,
        last_modified_date=str(cve.get("lastModified") or "").strip() or None,
        vuln_status=str(cve.get("vulnStatus") or "").strip(),
        cwes=cwes,
        ssvc_exploitation=ssvc_exp,
        ssvc_automatable=ssvc_auto,
        ssvc_technical_impact=ssvc_imp,
        advisory_urls=advisory_urls[:8],
        nvd_url=nvd_url,
    )


def merge_vulnerability_records(
    base: VulnerabilityRecord,
    incoming: VulnerabilityRecord,
) -> VulnerabilityRecord:
    """Merge CISA KEV and NVD CVE 2.0 records for the same CVE ID cleanly."""
    merged_sources = _dedup_list(base.sources + incoming.sources, limit=4)

    # Prefer CISA KEV authoritative vendor/product/ransomware/action when available.
    kev_first = base if base.kev_listed and "cisa_kev" in base.sources else incoming
    other = incoming if kev_first is base else base

    vendor = kev_first.vendor or other.vendor
    product = kev_first.product or other.product
    vuln_name = kev_first.vulnerability_name or other.vulnerability_name
    description = (
        other.description
        if len(other.description) > len(kev_first.description)
        else kev_first.description
    )

    # Prefer higher/richer CVSS data.
    cvss_src = base if base.cvss_score is not None else incoming
    if base.cvss_score is not None and incoming.cvss_score is not None:
        cvss_src = base if (base.cvss_version or "") >= (incoming.cvss_version or "") else incoming

    ransomware_use = "Unknown"
    if base.ransomware_use.lower() == "known" or incoming.ransomware_use.lower() == "known":
        ransomware_use = "Known"
    elif kev_first.ransomware_use:
        ransomware_use = kev_first.ransomware_use

    return VulnerabilityRecord(
        cve_id=base.cve_id,
        sources=merged_sources,
        kev_listed=base.kev_listed or incoming.kev_listed,
        vendor=vendor,
        product=product,
        vulnerability_name=vuln_name,
        description=description,
        cvss_version=cvss_src.cvss_version,
        cvss_score=cvss_src.cvss_score,
        cvss_severity=cvss_src.cvss_severity if cvss_src.cvss_score is not None else (base.cvss_severity if base.cvss_severity != "UNKNOWN" else incoming.cvss_severity),
        cvss_vector=cvss_src.cvss_vector,
        attack_vector=cvss_src.attack_vector or other.attack_vector,
        ransomware_use=ransomware_use,
        forensic_triage=kev_first.forensic_triage or other.forensic_triage,
        date_added=kev_first.date_added or other.date_added,
        due_date=kev_first.due_date or other.due_date,
        required_action=kev_first.required_action or other.required_action,
        published_date=base.published_date or incoming.published_date,
        last_modified_date=base.last_modified_date or incoming.last_modified_date,
        vuln_status=base.vuln_status or incoming.vuln_status,
        cwes=_dedup_list(base.cwes + incoming.cwes, limit=8),
        ssvc_exploitation=base.ssvc_exploitation or incoming.ssvc_exploitation,
        ssvc_automatable=base.ssvc_automatable or incoming.ssvc_automatable,
        ssvc_technical_impact=base.ssvc_technical_impact or incoming.ssvc_technical_impact,
        advisory_urls=_dedup_list(base.advisory_urls + incoming.advisory_urls, limit=8),
        nvd_url=base.nvd_url or incoming.nvd_url or _nvd_url_for_cve(base.cve_id),
        matched_keywords=_dedup_list(base.matched_keywords + incoming.matched_keywords, limit=12),
    )


def filter_vulnerability(
    record: VulnerabilityRecord,
    config: RadarConfig,
    now: datetime,
    apply_cvss_filters: bool = True,
) -> Tuple[bool, List[str]]:
    """Evaluate all configured filters and return (matches, matched_keywords)."""
    if config.cve_ids and record.cve_id.upper() not in config.cve_ids:
        return False, []

    if config.kev_only and not record.kev_listed:
        return False, []

    if config.ransomware_only and record.ransomware_use.lower() != "known":
        return False, []

    if config.vendors:
        vendor_hay = f"{record.vendor} {record.vulnerability_name} {record.description}".lower()
        if not any(v.lower() in vendor_hay for v in config.vendors):
            return False, []

    if config.products:
        prod_hay = f"{record.product} {record.vulnerability_name} {record.description}".lower()
        if not any(p.lower() in prod_hay for p in config.products):
            return False, []

    if config.cwes:
        rec_cwes = {c.upper() for c in record.cwes}
        if not any(c.upper() in rec_cwes for c in config.cwes):
            return False, []

    # Apply lookbackDays only when explicit CVE IDs were not requested.
    if config.lookback_days > 0 and not config.cve_ids:
        cutoff = now - timedelta(days=config.lookback_days)
        ref_dt = (
            parse_date_utc(record.date_added)
            or parse_date_utc(record.published_date)
            or parse_date_utc(record.last_modified_date)
        )
        if ref_dt is not None and ref_dt < cutoff:
            return False, []

    if apply_cvss_filters:
        if config.severities:
            if record.cvss_severity.upper() not in config.severities:
                return False, []
        if config.min_cvss_score > 0.0:
            if record.cvss_score is None or record.cvss_score < config.min_cvss_score:
                return False, []

    matched_terms: List[str] = []
    if config.search_terms:
        corpus = " ".join(
            [
                record.cve_id,
                record.vendor,
                record.product,
                record.vulnerability_name,
                record.description,
                record.required_action,
                " ".join(record.cwes),
            ]
        ).lower()
        for term in config.search_terms:
            if term.lower() in corpus:
                matched_terms.append(term)
        if not matched_terms:
            return False, []

    return True, matched_terms


def build_nvd_search_url(
    config: RadarConfig,
    now: datetime,
    start_index: int = 0,
    results_per_page: int = 50,
) -> str:
    """Build a valid NVD CVE 2.0 API search URL from config."""
    params: List[Tuple[str, str]] = [
        ("resultsPerPage", str(max(1, min(2000, results_per_page)))),
        ("startIndex", str(max(0, start_index))),
    ]

    search_tokens: List[str] = []
    if config.query.strip():
        search_tokens.append(config.query.strip())
    elif config.keywords:
        search_tokens.append(config.keywords[0])
    if config.vendors and not search_tokens:
        search_tokens.append(config.vendors[0])
    if config.products:
        search_tokens.append(config.products[0])

    if search_tokens:
        params.append(("keywordSearch", " ".join(search_tokens)))

    if len(config.severities) == 1 and config.severities[0] in (
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
    ):
        params.append(("cvssV3Severity", config.severities[0]))

    if len(config.cwes) == 1:
        params.append(("cweId", config.cwes[0]))

    if config.lookback_days > 0:
        clamped_days = min(120, config.lookback_days)
        start_dt = now - timedelta(days=clamped_days)
        params.append(("lastModStartDate", _format_nvd_timestamp(start_dt)))
        params.append(("lastModEndDate", _format_nvd_timestamp(now)))

    query_str = urllib.parse.urlencode(params)
    flags: List[str] = ["noRejected"]
    if config.kev_only:
        flags.append("hasKev")
    return f"{NVD_CVE_API_URL}?{query_str}&{'&'.join(flags)}"


def build_nvd_cve_lookup_url(cve_id: str) -> str:
    query_str = urllib.parse.urlencode([("cveId", cve_id.strip().upper())])
    return f"{NVD_CVE_API_URL}?{query_str}"


def fetch_cisa_kev_catalog(
    fetch_json: Callable[[str], Any],
) -> Tuple[Dict[str, Any], List[VulnerabilityRecord]]:
    """Download and parse the official CISA KEV JSON catalog."""
    payload = fetch_json(CISA_KEV_URL)
    return parse_cisa_kev_catalog(payload)


def fetch_nvd_cve_by_id(
    cve_id: str,
    fetch_json: Callable[[str, Optional[Mapping[str, str]]], Any],
    api_key: str = "",
) -> Optional[VulnerabilityRecord]:
    """Fetch a single CVE from NVD CVE 2.0 API."""
    headers = {"apiKey": api_key} if api_key else None
    payload = fetch_json(build_nvd_cve_lookup_url(cve_id), headers)
    if not isinstance(payload, Mapping):
        return None
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list) or not vulns:
        return None
    return parse_nvd_cve_item(vulns[0])


def fetch_nvd_cve_pages(
    config: RadarConfig,
    now: datetime,
    fetch_json: Callable[[str, Optional[Mapping[str, str]]], Any],
    can_afford_query: Callable[[], bool],
    on_query_charged: Callable[[], None],
    before_nvd_request: Optional[Callable[[], None]] = None,
) -> Tuple[List[VulnerabilityRecord], int, int, bool]:
    """Fetch paginated NVD CVE 2.0 search results respecting budget caps."""
    records: List[VulnerabilityRecord] = []
    pages_fetched = 0
    raw_scanned = 0
    budget_stopped = False
    per_page = min(100, max(25, config.max_output_items * 3))
    headers = {"apiKey": config.nvd_api_key} if config.nvd_api_key else None

    for page_idx in range(config.max_nvd_pages):
        if not can_afford_query():
            budget_stopped = True
            break
        if before_nvd_request is not None:
            before_nvd_request()
        start_index = page_idx * per_page
        url = build_nvd_search_url(
            config,
            now=now,
            start_index=start_index,
            results_per_page=per_page,
        )
        payload = fetch_json(url, headers)
        on_query_charged()
        pages_fetched += 1

        if not isinstance(payload, Mapping):
            break
        vulns = payload.get("vulnerabilities")
        if not isinstance(vulns, list) or not vulns:
            break

        raw_scanned += len(vulns)
        for item in vulns:
            rec = parse_nvd_cve_item(item)
            if rec is not None:
                records.append(rec)

        total_results = int(payload.get("totalResults") or 0)
        if start_index + len(vulns) >= total_results:
            break

    return records, pages_fetched, raw_scanned, budget_stopped


def get_supported_sources_catalog() -> List[Dict[str, Any]]:
    """Return official feed catalog, DevSecOps matrix synergy, and compliance policy."""
    return [
        {
            "source_id": "cisa_kev",
            "name": "CISA Known Exploited Vulnerabilities (KEV) Catalog",
            "publisher": "Cybersecurity and Infrastructure Security Agency (U.S. Government)",
            "endpoint": CISA_KEV_URL,
            "license": "Public Domain / U.S. Federal Open Security Feed",
            "auth_required": False,
            "coverage": "Authoritative catalog of vulnerabilities with confirmed active exploitation in the wild, BOD due dates, and ransomware campaign flags.",
        },
        {
            "source_id": "nvd_cve",
            "name": "NIST National Vulnerability Database (NVD) CVE 2.0 API",
            "publisher": "National Institute of Standards and Technology (NIST)",
            "endpoint": NVD_CVE_API_URL,
            "license": "Public Domain / U.S. Government Open API",
            "auth_required": False,
            "optional_api_key": "nvdApiKey / NVD_API_KEY increases rate limits from 5 req/30s to 50 req/30s.",
            "coverage": "CVSS v4.0/v3.1/v3.0/v2.0 base scores and vectors, CWE weaknesses, CISA SSVC triage signals, CPE configurations, and vendor advisories.",
        },
        {
            "devsecops_matrix_integration": {
                "supply_chain_actor": "package-supply-chain-intel-mcp",
                "perimeter_tls_dns_actor": "domain-tls-dns-security-mcp",
                "workflow": "Combine dependency OSV/CVE health and domain TLS/DNS posture with CISA KEV active-exploitation SLAs for end-to-end DevSecOps remediation.",
            }
        },
    ]
