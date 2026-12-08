"""Offline unit tests for CISA KEV + NVD CVE 2.0 parsing, filtering, scoring, and engine."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Mapping, Optional

_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from src.engine import RadarEngine
from src.fetcher import SafeHttpFetcher
from src.models import RadarConfig
from src.sources import CISA_KEV_URL

FIXTURE_KEV_CATALOG: Dict[str, Any] = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.12.07",
    "dateReleased": "2026-12-07T18:00:00Z",
    "count": 3,
    "vulnerabilities": [
        {
            "cveID": "CVE-2026-145693",
            "vendorProject": "Microsoft",
            "product": "Exchange Server",
            "vulnerabilityName": "Microsoft Exchange Server XSS Vulnerability",
            "dateAdded": "2026-12-07",
            "shortDescription": "Improper neutralization in OWA allows script execution.",
            "requiredAction": "Apply mitigations per BOD 26-04.",
            "dueDate": "2026-12-10",
            "knownRansomwareCampaignUse": "Unknown",
            "forensicTriage": "Yes",
            "notes": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145693",
            "cwes": ["CWE-79"],
        },
        {
            "cveID": "CVE-2024-3400",
            "vendorProject": "Palo Alto Networks",
            "product": "PAN-OS",
            "vulnerabilityName": "Palo Alto Networks PAN-OS OS Command Injection",
            "dateAdded": "2024-04-12",
            "shortDescription": "Command injection in GlobalProtect gateway allows unauthenticated root RCE.",
            "requiredAction": "Apply updates per vendor instructions.",
            "dueDate": "2024-04-19",
            "knownRansomwareCampaignUse": "Known",
            "notes": "https://security.paloaltonetworks.com/CVE-2024-3400",
            "cwes": ["CWE-77"],
        },
        {
            "cveID": "CVE-2023-22515",
            "vendorProject": "Atlassian",
            "product": "Confluence Data Center",
            "vulnerabilityName": "Atlassian Confluence Broken Access Control",
            "dateAdded": "2023-10-05",
            "shortDescription": "Allows unauthenticated attacker to create administrator accounts.",
            "requiredAction": "Patch immediately.",
            "dueDate": "2023-10-26",
            "knownRansomwareCampaignUse": "Known",
            "notes": "https://confluence.atlassian.com/security/cve-2023-22515",
            "cwes": ["CWE-284"],
        },
    ],
}

FIXTURE_NVD_BY_ID: Dict[str, Dict[str, Any]] = {
    "CVE-2026-145693": {
        "resultsPerPage": 1,
        "startIndex": 0,
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-145693",
                    "published": "2026-12-07T19:17:39.013",
                    "lastModified": "2026-12-07T20:43:33.173",
                    "vulnStatus": "Analyzed",
                    "descriptions": [
                        {"lang": "en", "value": "Microsoft Exchange Server OWA XSS vulnerability."}
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "type": "Primary",
                                "cvssData": {
                                    "version": "3.1",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
                                    "baseScore": 9.3,
                                    "baseSeverity": "CRITICAL",
                                    "attackVector": "NETWORK",
                                },
                            }
                        ],
                        "ssvcV203": [
                            {
                                "ssvcData": {
                                    "options": [
                                        {"exploitation": "active"},
                                        {"automatable": "no"},
                                        {"technicalImpact": "total"},
                                    ]
                                }
                            }
                        ],
                    },
                    "weaknesses": [
                        {"description": [{"lang": "en", "value": "CWE-79"}]}
                    ],
                    "references": [
                        {"url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145693"}
                    ],
                }
            }
        ],
    },
    "CVE-2024-3400": {
        "resultsPerPage": 1,
        "startIndex": 0,
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-3400",
                    "published": "2024-04-12T00:00:00.000",
                    "lastModified": "2024-05-01T00:00:00.000",
                    "vulnStatus": "Analyzed",
                    "descriptions": [
                        {"lang": "en", "value": "PAN-OS GlobalProtect command injection."}
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "type": "Primary",
                                "cvssData": {
                                    "version": "3.1",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                    "baseScore": 10.0,
                                    "baseSeverity": "CRITICAL",
                                    "attackVector": "NETWORK",
                                },
                            }
                        ],
                        "ssvcV203": [
                            {
                                "ssvcData": {
                                    "options": [
                                        {"exploitation": "active"},
                                        {"automatable": "yes"},
                                        {"technicalImpact": "total"},
                                    ]
                                }
                            }
                        ],
                    },
                    "weaknesses": [
                        {"description": [{"lang": "en", "value": "CWE-77"}]}
                    ],
                    "references": [],
                }
            }
        ],
    },
    "CVE-2024-3094": {
        "resultsPerPage": 1,
        "startIndex": 0,
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-3094",
                    "published": "2024-03-29T17:15:21.150",
                    "lastModified": "2026-11-23T14:17:21.190",
                    "vulnStatus": "Modified",
                    "descriptions": [
                        {"lang": "en", "value": "Malicious code in xz liblzma tarballs."}
                    ],
                    "affected": [
                        {
                            "affectedData": [
                                {"vendor": "tukaani", "product": "xz"}
                            ]
                        }
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "type": "Primary",
                                "cvssData": {
                                    "version": "3.1",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                    "baseScore": 10.0,
                                    "baseSeverity": "CRITICAL",
                                    "attackVector": "NETWORK",
                                },
                            }
                        ]
                    },
                    "weaknesses": [
                        {"description": [{"lang": "en", "value": "CWE-506"}]}
                    ],
                    "references": [
                        {"url": "https://tukaani.org/xz-backdoor/"}
                    ],
                }
            }
        ],
    },
}

FIXTURE_NVD_SEARCH_EXCHANGE: Dict[str, Any] = {
    "resultsPerPage": 50,
    "startIndex": 0,
    "totalResults": 2,
    "vulnerabilities": [
        FIXTURE_NVD_BY_ID["CVE-2026-145693"]["vulnerabilities"][0],
        {
            "cve": {
                "id": "CVE-2025-99999",
                "published": "2025-11-01T10:00:00.000",
                "lastModified": "2025-11-02T10:00:00.000",
                "vulnStatus": "Analyzed",
                "descriptions": [
                    {"lang": "en", "value": "Exchange Server medium info disclosure."}
                ],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {"criteria": "cpe:2.3:a:microsoft:exchange_server:2019:*:*:*:*:*:*:*"}
                                ]
                            }
                        ]
                    }
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "type": "Primary",
                            "cvssData": {
                                "version": "3.1",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
                                "baseScore": 4.3,
                                "baseSeverity": "MEDIUM",
                                "attackVector": "NETWORK",
                            },
                        }
                    ]
                },
                "weaknesses": [],
                "references": [],
            }
        },
    ],
}


class _StubFetcher(SafeHttpFetcher):
    def __init__(self) -> None:
        super().__init__(
            dns_resolver=lambda h, p: ["23.45.67.89"],
            sleep_fn=lambda _: None,
        )
        self.requested_urls: list[str] = []

    def get_json(
        self,
        url: str,
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> Any:
        self.requested_urls.append(url)
        if url == CISA_KEV_URL:
            return FIXTURE_KEV_CATALOG
        for cve_id, payload in FIXTURE_NVD_BY_ID.items():
            if f"cveId={cve_id}" in url:
                return payload
        if "keywordSearch=" in url:
            return FIXTURE_NVD_SEARCH_EXCHANGE
        return {"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "vulnerabilities": []}


class TestSourcesAndEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)

    def test_ransomware_and_vendor_filtering_with_nvd_enrichment(self) -> None:
        fetcher = _StubFetcher()
        engine = RadarEngine(
            fetcher=fetcher,
            now_provider=lambda: self.now,
            sleep_fn=lambda _: None,
        )
        cfg = RadarConfig.from_input(
            {
                "vendors": ["Palo Alto Networks"],
                "ransomwareOnly": True,
                "kevOnly": True,
                "severities": ["CRITICAL"],
                "maxNvdEnrichments": 3,
            }
        )
        result = engine.run(cfg)
        self.assertEqual(result.total_returned, 1)
        vuln = result.vulnerabilities[0]
        self.assertEqual(vuln.cve_id, "CVE-2024-3400")
        self.assertTrue(vuln.kev_listed)
        self.assertEqual(vuln.ransomware_use, "Known")
        self.assertEqual(vuln.cvss_score, 10.0)
        self.assertEqual(vuln.cvss_severity, "CRITICAL")
        self.assertEqual(vuln.ssvc_exploitation, "active")
        self.assertEqual(vuln.ssvc_automatable, "yes")
        self.assertTrue(vuln.is_overdue)
        self.assertEqual(vuln.remediation_priority, "P0_EMERGENCY")
        self.assertEqual(vuln.priority_score, 100.0)
        self.assertIn("KEV_SECURITY_BRIEF.md", result.markdown_brief)
        self.assertIn("CVE-2024-3400", result.markdown_brief)

    def test_kev_and_nvd_dedup_and_severity_filtering(self) -> None:
        fetcher = _StubFetcher()
        engine = RadarEngine(
            fetcher=fetcher,
            now_provider=lambda: self.now,
            sleep_fn=lambda _: None,
        )
        cfg = RadarConfig.from_input(
            {
                "query": "Exchange",
                "severities": ["CRITICAL"],
                "minCvssScore": 9.0,
            }
        )
        result = engine.run(cfg)
        # CVE-2026-145693 appears in both KEV and NVD search -> deduplicated into 1 CRITICAL record
        # CVE-2025-99999 is MEDIUM 4.3 -> filtered out by CRITICAL & minCvssScore 9.0
        self.assertEqual(result.total_returned, 1)
        self.assertGreaterEqual(result.duplicates_removed, 1)
        v = result.vulnerabilities[0]
        self.assertEqual(v.cve_id, "CVE-2026-145693")
        self.assertEqual(sorted(v.sources), ["cisa_kev", "nvd_cve"])
        self.assertEqual(v.days_until_due, 2)
        self.assertFalse(v.is_overdue)
        self.assertEqual(v.remediation_priority, "P0_EMERGENCY")

    def test_explicit_cve_id_lookup_non_kev(self) -> None:
        fetcher = _StubFetcher()
        engine = RadarEngine(
            fetcher=fetcher,
            now_provider=lambda: self.now,
            sleep_fn=lambda _: None,
        )
        cfg = RadarConfig.from_input({"cveIds": ["CVE-2024-3094"]})
        result = engine.run(cfg)
        self.assertEqual(result.total_returned, 1)
        v = result.vulnerabilities[0]
        self.assertEqual(v.cve_id, "CVE-2024-3094")
        self.assertFalse(v.kev_listed)
        self.assertEqual(v.cvss_score, 10.0)
        self.assertEqual(v.vendor, "tukaani")
        self.assertEqual(v.product, "xz")
        self.assertEqual(v.remediation_priority, "P1_URGENT")

    def test_finite_budget_stops_cleanly_without_overspend(self) -> None:
        fetcher = _StubFetcher()
        engine = RadarEngine(
            fetcher=fetcher,
            now_provider=lambda: self.now,
            sleep_fn=lambda _: None,
        )
        # $0.015 allows start ($0.005) + kev sync ($0.010), stops before NVD query ($0.008)
        cfg = RadarConfig.from_input(
            {
                "maxBudgetUsd": 0.015,
                "maxNvdEnrichments": 2,
            }
        )
        result = engine.run(cfg)
        self.assertTrue(result.budget_stopped)
        self.assertLessEqual(result.billing["total_usd"], 0.015)
        self.assertEqual(result.total_returned, 0)


if __name__ == "__main__":
    unittest.main()
