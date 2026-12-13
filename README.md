# CISA KEV & NVD CVE Security Intelligence Radar MCP

**Quick Try (Zero-Clone):** `uvx --from git+https://github.com/allengoldon/cisa-kev-nvd-radar-mcp cisa-kev-nvd-radar-mcp --kev-only --max-output-items 5` *(add `--mcp` for stdio MCP, or `pip install git+https://github.com/allengoldon/cisa-kev-nvd-radar-mcp`)*

Production Apify Actor, standalone Python CLI, and **Model Context Protocol (MCP)** stdio server for real-time vulnerability triage across the **U.S. CISA Known Exploited Vulnerabilities (KEV)** catalog and the **NIST NVD CVE 2.0** public API.

Designed as part of an integrated **DevSecOps Security Radar Matrix**:
- **`cisa-kev-nvd-radar-mcp`** — Active in-the-wild exploitation, ransomware linkage, BOD deadlines, CVSS/SSVC scoring, and patch SLAs.
- **`package-supply-chain-intel-mcp`** — npm & PyPI dependency health, download velocity, and OSV/CVE audit.
- **`domain-tls-dns-security-mcp`** — Perimeter TLS/SSL certificates, DNS-over-HTTPS (SPF/DMARC/CAA), and HTTP security headers.

Zero web scraping, zero third-party runtime dependencies for CLI/MCP (Python 3.9+ stdlib only), strict SSRF allowlisting, micro-USD Pay-Per-Event (PPE) billing with `math.isfinite()` protection, and automated `KEV_SECURITY_BRIEF.md` reporting.

---

## Key Capabilities

- **Official Public Vulnerability Feeds (Zero Scraping):**
  - **CISA KEV JSON Catalog:** `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
  - **NIST NVD CVE 2.0 API:** `https://services.nvd.nist.gov/rest/json/cves/2.0` (works out of the box without authentication; optionally accepts `nvdApiKey` / `NVD_API_KEY` for higher rate limits).
- **Multi-Dimensional Security Triage Filtering:**
  - Filter by **vendors**, **products**, **CVSS severities** (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), **minimum CVSS base score**, **known ransomware campaign usage** (`ransomwareOnly`), **KEV-only** (`kevOnly`), **CWE IDs**, **exact CVE IDs**, **lookback window**, and **free-text keywords**.
- **Cross-Enrichment & Deduplication:**
  - Automatically correlates CISA KEV entries (BOD due dates, required actions, forensic triage flags, ransomware usage) with NIST NVD CVE 2.0 telemetry (CVSS v4.0/v3.1/v3.0/v2.0 scores & vectors, CISA SSVC v2.0.3 `exploitation`/`automatable`/`technicalImpact`, CWEs, CPEs, and advisory URLs), collapsing duplicates by `cve_id`.
- **Deterministic 0–100 Remediation Priority & SLA Engine:**
  - **Active Exploitation (up to 35 pts):** CISA KEV listing (+30), SSVC `exploitation=active` (+5), CISA forensic triage (+3 capped at 35).
  - **Ransomware Campaign Linkage (up to 20 pts):** `knownRansomwareCampaignUse == "Known"` (+20).
  - **CVSS Base Severity / Score (up to 25 pts):** Scaled linearly from `cvss_score / 10 * 25`.
  - **Attack Surface & Automation (up to 10 pts):** Network attack vector (`AV:N`), low complexity (`AC:L`), no privileges (`PR:N`), no user interaction (`UI:N`), or SSVC `automatable=yes`.
  - **BOD Deadline Urgency & Recency (up to 10 pts):** Overdue BOD due date (+10), due within 7d (+9), due within 21d (+7), or recently added/published.
  - Maps scores and threat signals into actionable SLA tiers: **`P0_EMERGENCY`** (24h), **`P1_URGENT`** (72h), **`P2_HIGH`** (7d), **`P3_SCHEDULED`** (30d).
- **SSRF-Hardened HTTP Client:**
  - Strictly enforces HTTPS on port `443`, host allowlist (`www.cisa.gov`, `services.nvd.nist.gov`), rejects IP literals and embedded credentials, validates DNS resolution against loopback/RFC1918/CGNAT/link-local/IMDS ranges, validates every redirect hop, and enforces a 20 MiB response ceiling.

---

## Pay-Per-Event (PPE) Pricing

| Event Name | Description | Unit Price (USD) |
| --- | --- | ---: |
| `apify-actor-start` | Charged once when a run initializes | `$0.005` |
| `kev-feed-synced` | Charged once when the official CISA KEV catalog is fetched and parsed | `$0.010` |
| `nvd-cve-queried` | Charged per official NIST NVD CVE 2.0 API query or CVE enrichment lookup | `$0.008` |
| `cve-priority-triaged` | Charged per deduplicated, scored vulnerability record emitted | `$0.002` |

Example run syncing CISA KEV, enriching top 3 CVEs via NVD, and returning 10 prioritized vulnerabilities:
`$0.005 + $0.010 + (3 × $0.008) + (10 × $0.002) = $0.059`.

---

## Input Configuration

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `query` | string | `""` | Optional search query across CVE ID, vendor, product, and description. |
| `keywords` | stringList | `[]` | Additional OR-matched keywords. |
| `cveIds` | stringList | `[]` | Exact CVE IDs to inspect (e.g., `["CVE-2024-3094"]`). |
| `sources` | stringList | `["cisa_kev", "nvd_cve"]` | Official feeds to query. |
| `vendors` | stringList | `[]` | Vendor filter (e.g., `["Microsoft", "Cisco"]`). |
| `products` | stringList | `[]` | Product filter (e.g., `["Exchange Server", "PAN-OS"]`). |
| `severities` | stringList | `[]` | Filter by CVSS severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `NONE`). |
| `minCvssScore` | number | `0` | Minimum CVSS base score (`0.0`–`10.0`). |
| `ransomwareOnly` | boolean | `false` | Restrict to vulnerabilities with known ransomware campaign usage. |
| `kevOnly` | boolean | `false` | Exclude NVD-only CVEs not in the CISA KEV catalog. |
| `cwes` | stringList | `[]` | Filter by CWE IDs (e.g., `["CWE-78", "CWE-79"]`). |
| `lookbackDays` | integer | `0` | Restrict to records added/published within the last N days (`0` = all dates). |
| `maxNvdEnrichments` | integer | `5` | Max individual NVD CVE lookups (`0`–`25`). |
| `maxNvdPages` | integer | `1` | Max paginated NVD search API pages (`1`–`5`). |
| `maxOutputItems` | integer | `25` | Max ranked vulnerabilities emitted (`1`–`200`). |
| `nvdApiKey` | string | `""` | Optional NIST NVD API key for higher rate limits. |
| `maxBudgetCents` | integer | `0` | Optional soft budget cap in USD cents (`0` = inherit platform limit). |

---

## Output Artifacts

1. **Dataset (`items`):** Prioritized records containing `priority_score`, `remediation_priority`, `remediation_sla`, `cve_id`, `kev_listed`, `ransomware_use`, `cvss_score`, `cvss_severity`, `cvss_vector`, `vendor`, `product`, `due_date`, `days_until_due`, `is_overdue`, `cwes`, `ssvc_exploitation`, `recommended_action`, and `advisory_urls`.
2. **Key-Value Store `OUTPUT`:** Full JSON summary with `kev_catalog_meta`, `priority_tier_counts`, `source_stats`, exact micro-USD `billing`, and `vulnerabilities`.
3. **Key-Value Store `KEV_SECURITY_BRIEF.md`:** Executive Markdown remediation matrix and top-15 action cards.

---

## Local CLI Usage

```bash
# Sync CISA KEV + NVD for Microsoft ransomware-linked or critical vulnerabilities
python3 -B -m src.main \
  --vendors "Microsoft" \
  --ransomware-only \
  --max-nvd-enrichments 3 \
  --max-output-items 10 \
  --output-json ./out/kev_report.json \
  --output-md ./out/KEV_SECURITY_BRIEF.md

# Look up specific CVE IDs and render Markdown brief to stdout
python3 -B -m src.main \
  --cve-ids "CVE-2024-3094,CVE-2026-145693" \
  --format markdown
```

---

## MCP Server Integration (JSON-RPC 2.0 over stdio)

Start the MCP stdio server:

```bash
python3 -B -m src.main --mcp
```

Example MCP client configuration:

```json
{
  "mcpServers": {
    "cisa-kev-nvd-radar": {
      "command": "python3",
      "args": ["-B", "-m", "src.main", "--mcp"],
      "cwd": "/path/to/cisa-kev-nvd-radar-mcp"
    }
  }
}
```

### Exposed MCP Tools

- `search_kev_nvd_vulnerabilities`: Filter and score CISA KEV + NVD CVE 2.0 vulnerabilities.
- `lookup_cve_intelligence`: Targeted inspection of exact `cve_ids` across KEV and NVD.
- `get_kev_security_brief`: Generate `KEV_SECURITY_BRIEF.md` remediation brief.
- `list_intel_sources`: Return official source catalog, DevSecOps matrix integration, and compliance policy.

### Exposed MCP Resources

- `kev-nvd-radar://sources`: JSON catalog of CISA KEV & NVD CVE 2.0 endpoints.
- `kev-nvd-radar://pricing`: JSON Pay-Per-Event pricing plan.

---

## Running Tests

```bash
python3 -B -m unittest discover -s tests -p "test_*.py" -v
```

---

## Hosted Cloud MCP & Companion DevPulse Labs Tools

- **Run Hosted on Apify Store:** [Apify Actor (`devpulse_labs/cisa-kev-nvd-radar-mcp`)](https://apify.com/devpulse_labs/cisa-kev-nvd-radar-mcp) — Pay-Per-Event pricing with a free tier.
- **One-Click Hosted MCP Endpoint:** [`https://mcp.apify.com/?actors=devpulse_labs/cisa-kev-nvd-radar-mcp`](https://mcp.apify.com/?actors=devpulse_labs/cisa-kev-nvd-radar-mcp) *(connect Claude Desktop, Cursor, or Windsurf using your Apify API token via `@apify/actors-mcp-server`).*
- **Build Your Own Hardened MCP Servers:** [**MCP Server & AI Agent Guardrail Production Starter Kit (`$29` Starter / `$49` Pro)**](https://havsoul.gumroad.com/l/mcp-production-starter-kit) — 5 Python stdlib & TypeScript ESM `stdio` + Streamable HTTP templates with SSRF DNS-pinning, token-bucket rate limiting, prompt-injection quarantine, and micro-USD budget circuit breakers.
- **Clip Web Tables & Technical Docs Offline:** [**Web Table & Docs Clipper Pro (`$19` Personal / `$49` Team)**](https://havsoul.gumroad.com/l/web-table-docs-clipper-pro) — 100% client-side Chrome extension (`connect-src 'none'`) exporting HTML tables (`colspan`/`rowspan`) & docs to GFM Markdown, deduplicated JSON, and Excel-safe UTF-8 CSV.
- **Audit Websites for AI Search (GEO/SEO):** [**AI Search GEO/SEO Agency Delivery Kit (`$29` Solo / `$59` Agency)**](https://havsoul.gumroad.com/l/ai-geo-audit-agency-kit) + free browser [**DevPulse GEO Tools (`llms.txt`, 14 AI Bots `robots.txt` & JSON-LD)**](https://allengoldon.github.io/llms-txt-geo-tools/).
- **Save 60%+ With the Flagship Bundle:** [**DevPulse All-Access Bundle (`$99` Solo / `$149` Agency Unlimited)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle) **(`LIVE!`)** — flagship B2B engineering kits + Unified Audit Runner + All-18 Live Apify MCP Enterprise Bridge.
- **Full Ecosystem Hub:** Explore all 24 MCP servers (18 live on Apify), 13 live Gumroad packs, 16 zero-upload browser suites, 2 live Chrome Web Store extensions, and 1 GitHub Action at [github.com/allengoldon](https://github.com/allengoldon).
