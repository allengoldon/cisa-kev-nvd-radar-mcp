# CISA KEV & NVD CVE Security Intelligence Radar MCP

**Triage actively exploited CISA Known Exploited Vulnerabilities (KEV) and NIST NVD CVE 2.0 records with ransomware linkage, CVSS/SSVC priority scoring, and 24h–30d BOD patch SLAs — zero API keys, zero scraping.**

| ☁️ Try Hosted Cloud MCP (24×7) | ⚡ Run Zero-Install via `uvx` | 📄 White-Label PDF & Commercial Kit |
| --- | --- | --- |
| [**Launch on Apify Cloud MCP →**](https://mcp.apify.com/?actors=devpulse_labs/cisa-kev-nvd-radar-mcp)<br>[Apify Store (`devpulse_labs`)](https://apify.com/devpulse_labs/cisa-kev-nvd-radar-mcp) | [**Copy `.vscode/mcp.json` & `uvx` →**](#quick-start-zero-install-uvx--ide-mcp-setup)<br>[GitHub Source](https://github.com/allengoldon/cisa-kev-nvd-radar-mcp) | [**Preview White-Label PDF Dossier (`Cmd/Ctrl+P`) →**](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html)<br>[**Buy DevSecOps Kit ($29/$59)**](https://havsoul.gumroad.com/l/devsecops-evidence-pack) · [**All-Access ($99)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle) |

> **Automate PR Gates & Read the Playbook:** [**DevPulse AI-Ready PR Gate (GitHub Marketplace)**](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) ([Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate)) · [**CISA KEV 4-Tier SLA, CycloneDX SBOM & SOC 2 Compliance Playbook**](https://allengoldon.github.io/guides/cisa-kev-sbom-soc2-compliance-playbook.html)

---

## Live Sample Output (Real Engine JSON + `KEV_SECURITY_BRIEF.md`)

Running `cisa-kev-nvd-radar-mcp` immediately correlates actively exploited CVEs, ransomware campaign linkage, CISA BOD due dates, and deterministic `0–100` remediation priority SLAs:

```json
{
  "cve_id": "CVE-2024-3400",
  "sources": ["cisa_kev", "nvd_cve"],
  "kev_listed": true,
  "vendor": "Palo Alto Networks",
  "product": "PAN-OS",
  "cvss_score": 10.0,
  "cvss_severity": "CRITICAL",
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
  "ransomware_use": "Known",
  "due_date": "2024-04-19",
  "is_overdue": true,
  "ssvc_exploitation": "active",
  "ssvc_automatable": "yes",
  "cwes": ["CWE-77"],
  "priority_score": 100.0,
  "remediation_priority": "P0_EMERGENCY",
  "remediation_sla": "24h - Emergency Patch / Isolate Exposed Assets",
  "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-3400"
}
```

Sample `KEV_SECURITY_BRIEF.md` Remediation Matrix:

| # | Score | Priority | CVE ID | KEV | Ransomware | CVSS | Vendor / Product | Due Date | SLA |
| ---: | ---: | --- | --- | --- | --- | ---: | --- | --- | --- |
| 1 | 100.0 | `P0_EMERGENCY` | [CVE-2024-3400](https://nvd.nist.gov/vuln/detail/CVE-2024-3400) | YES | Known | 10.0 (CRITICAL) | Palo Alto Networks / PAN-OS | 2024-04-19 | 24h - Emergency Patch / Isolate Exposed Assets |

---

## Quick Start: Zero-Install `uvx` & IDE MCP Setup

No third-party dependencies required (Python 3.9+ standard library only).

### 1. Run Immediately via `uvx` (Zero Clone)

```bash
# Sync CISA KEV + NVD for ransomware-linked Microsoft CVEs
uvx --from git+https://github.com/allengoldon/cisa-kev-nvd-radar-mcp \
  cisa-kev-nvd-radar-mcp \
  --vendors "Microsoft" \
  --ransomware-only \
  --max-nvd-enrichments 3 \
  --format markdown

# Local CLI run inspecting specific CVEs and saving JSON + KEV_SECURITY_BRIEF.md
python3 -B -m src.main \
  --cve-ids "CVE-2024-3094,CVE-2024-3400" \
  --output-json ./out/kev_report.json \
  --output-md ./out/KEV_SECURITY_BRIEF.md
```

### 2. VS Code (`.vscode/mcp.json`)

```json
{
  "servers": {
    "cisa-kev-nvd-radar": {
      "type": "stdio",
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/allengoldon/cisa-kev-nvd-radar-mcp",
        "cisa-kev-nvd-radar-mcp",
        "--mcp"
      ]
    }
  }
}
```

### 3. Claude Desktop / Cursor / Windsurf (`mcp.json`)

```json
{
  "mcpServers": {
    "cisa-kev-nvd-radar": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/allengoldon/cisa-kev-nvd-radar-mcp",
        "cisa-kev-nvd-radar-mcp",
        "--mcp"
      ]
    }
  }
}
```

### 4. Hosted Cloud MCP (24×7 Zero-Maintenance)

- **One-Click Cloud MCP:** [`https://mcp.apify.com/?actors=devpulse_labs/cisa-kev-nvd-radar-mcp`](https://mcp.apify.com/?actors=devpulse_labs/cisa-kev-nvd-radar-mcp)
- **Apify Store Actor:** [`https://apify.com/devpulse_labs/cisa-kev-nvd-radar-mcp`](https://apify.com/devpulse_labs/cisa-kev-nvd-radar-mcp)

---

## Free CLI/MCP vs. Commercial White-Label Kit ($29–$59 / $99 Bundle)

| Capability | Free Open-Source CLI & MCP (MIT) | [DevSecOps & Vendor KYB Pack ($29 Solo / $59 Team)](https://havsoul.gumroad.com/l/devsecops-evidence-pack) | [DevPulse All-Access Bundle ($99 Solo / $149 Team)](https://havsoul.gumroad.com/l/devpulse-all-access-bundle) |
| --- | :---: | :---: | :---: |
| Live CISA KEV + NIST NVD CVE 2.0 JSON & `KEV_SECURITY_BRIEF.md` | ✅ | ✅ | ✅ |
| `uvx` Stdio MCP Server + Apify Cloud MCP integration | ✅ | ✅ | ✅ |
| **White-label print/PDF Security Evidence Dossier** ([Live Preview](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html)) | — | ✅ | ✅ |
| **4-Tier CISA KEV SLA Policy + 40-Question SOC 2 / KYB Answer Bank** | — | ✅ | ✅ |
| **Offline Container/Dependency/TLS Scanners + Apify MCP Bridge Scripts** | — | ✅ | ✅ |
| **All 10+ DevSecOps, AI FinOps, GEO/SEO, OpsGuard & MCP Starter Kits (Save 60%+)** | — | — | ✅ |
| **Pricing Model** | Free (MIT) / Pay-Per-Event on Apify | **One-time purchase (Zero SaaS lock-in)** | **One-time purchase (All future v1.x updates)** |

---

## Key Capabilities

- **Official Public Vulnerability Feeds (Zero Scraping):**
  - **CISA KEV JSON Catalog:** `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
  - **NIST NVD CVE 2.0 API:** `https://services.nvd.nist.gov/rest/json/cves/2.0` (works out of the box without authentication; optionally accepts `nvdApiKey` / `NVD_API_KEY` for higher rate limits).
- **Multi-Dimensional Security Triage Filtering:** Filter by **vendors**, **products**, **CVSS severities** (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), **minimum CVSS base score**, **known ransomware campaign usage** (`ransomwareOnly`), **KEV-only** (`kevOnly`), **CWE IDs**, **exact CVE IDs**, **lookback window**, and **free-text keywords**.
- **Cross-Enrichment & Deduplication:** Correlates CISA KEV entries (BOD due dates, required actions, forensic triage flags, ransomware usage) with NIST NVD CVE 2.0 telemetry (CVSS v4.0/v3.1/v3.0/v2.0 scores & vectors, CISA SSVC v2.0.3 `exploitation`/`automatable`/`technicalImpact`, CWEs, CPEs, and advisory URLs), collapsing duplicates by `cve_id`.
- **Deterministic 0–100 Remediation Priority & SLA Engine:**
  - **Active Exploitation (up to 35 pts):** CISA KEV listing (+30), SSVC `exploitation=active` (+5), CISA forensic triage (+3 capped at 35).
  - **Ransomware Campaign Linkage (up to 20 pts):** `knownRansomwareCampaignUse == "Known"` (+20).
  - **CVSS Base Severity / Score (up to 25 pts):** Scaled linearly from `cvss_score / 10 * 25`.
  - **Attack Surface & Automation (up to 10 pts):** Network attack vector (`AV:N`), low complexity (`AC:L`), no privileges (`PR:N`), no user interaction (`UI:N`), or SSVC `automatable=yes`.
  - **BOD Deadline Urgency & Recency (up to 10 pts):** Overdue BOD due date (+10), due within 7d (+9), due within 21d (+7), or recently added/published.
  - Maps scores into actionable SLA tiers: **`P0_EMERGENCY`** (24h), **`P1_URGENT`** (72h), **`P2_HIGH`** (7d), **`P3_SCHEDULED`** (30d).
- **SSRF-Hardened HTTP Client:** Strictly enforces HTTPS on port `443`, host allowlist (`www.cisa.gov`, `services.nvd.nist.gov`), rejects IP literals and embedded credentials, validates DNS resolution against private/loopback/CGNAT/link-local/IMDS ranges, validates every redirect hop, and enforces a 20 MiB response ceiling.

---

## Pay-Per-Event (PPE) Pricing & Input Configuration

| Event Name | Description | Unit Price (USD) |
| --- | --- | ---: |
| `apify-actor-start` | Charged once when a run initializes | `$0.005` |
| `kev-feed-synced` | Charged once when the official CISA KEV catalog is fetched and parsed | `$0.010` |
| `nvd-cve-queried` | Charged per official NIST NVD CVE 2.0 API query or CVE enrichment lookup | `$0.008` |
| `cve-priority-triaged` | Charged per deduplicated, scored vulnerability record emitted | `$0.002` |

Example run syncing CISA KEV, enriching top 3 CVEs via NVD, and returning 10 prioritized vulnerabilities: `$0.005 + $0.010 + (3 × $0.008) + (10 × $0.002) = $0.059`.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `query` / `keywords` | string / stringList | `""` / `[]` | Optional search terms across CVE ID, vendor, product, and description. |
| `cveIds` | stringList | `[]` | Exact CVE IDs to inspect (e.g., `["CVE-2024-3094"]`). |
| `sources` | stringList | `["cisa_kev", "nvd_cve"]` | Official feeds to query. |
| `vendors` / `products` | stringList | `[]` | Vendor or product filters (e.g., `["Microsoft", "Cisco"]`). |
| `severities` / `minCvssScore` | stringList / number | `[]` / `0` | Filter by CVSS severity or minimum score (`0.0`–`10.0`). |
| `ransomwareOnly` / `kevOnly` | boolean | `false` | Restrict to known ransomware campaigns or KEV-listed CVEs. |
| `cwes` / `lookbackDays` | stringList / integer | `[]` / `0` | Filter by CWE IDs or lookback window in days. |
| `maxNvdEnrichments` / `maxOutputItems` | integer | `5` / `25` | Caps on NVD enrichments (`0`–`25`) and emitted records (`1`–`200`). |
| `nvdApiKey` / `maxBudgetCents` | string / integer | `""` / `0` | Optional NIST NVD API key and optional soft budget cap in USD cents. |

### Exposed MCP Tools & Resources

- **Tools:** `search_kev_nvd_vulnerabilities`, `lookup_cve_intelligence`, `get_kev_security_brief`, `list_intel_sources`
- **Resources:** `kev-nvd-radar://sources`, `kev-nvd-radar://pricing`
- **Output Artifacts:** Apify Dataset (`items`), Key-Value Store `OUTPUT`, Key-Value Store `KEV_SECURITY_BRIEF.md`.

---

## Integrated DevSecOps & Vendor KYB Security Radar Matrix

Combine `cisa-kev-nvd-radar-mcp` with the rest of the DevPulse DevSecOps cluster for end-to-end container, dependency, perimeter, and sanctions triage:

| Tool / Pack | Focus Area | Links |
| --- | --- | --- |
| **`container-image-osv-dockerhub-radar-mcp`** | Docker Hub multi-arch tags, `:latest` digest drift, Dockerfile & SBOM OSV/KEV | [GitHub](https://github.com/allengoldon/container-image-osv-dockerhub-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/container-image-osv-dockerhub-radar-mcp) |
| **`package-supply-chain-intel-mcp`** | npm & PyPI dependency OSV CVEs, bus factor, licenses & download velocity | [GitHub](https://github.com/allengoldon/package-supply-chain-intel-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/package-supply-chain-intel-mcp) |
| **`ofac-sanctions-kyb-radar-mcp`** | US Treasury OFAC SDN, Non-SDN & Trade.gov BIS vendor KYB screening | [GitHub](https://github.com/allengoldon/ofac-sanctions-kyb-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/ofac-sanctions-kyb-radar-mcp) |
| **`domain-tls-dns-security-mcp`** | Perimeter TLS/SSL certs, SPF/DMARC/DKIM/CAA DNS & HTTP headers | [GitHub](https://github.com/allengoldon/domain-tls-dns-security-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/domain-tls-dns-security-mcp) |
| **`devpulse-ai-ready-pr-gate`** | Free GitHub Action enforcing Dockerfile, OpenAPI, CSP/HSTS & SARIF gates | [GitHub Marketplace](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) · [Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate) |
| **`DevSecOps & Vendor KYB Evidence Pack`** | Printable white-label HTML/PDF dossiers + 40-question SOC 2 / KYB pack ($29/$59) | [Live Preview](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) · [Buy on Gumroad](https://havsoul.gumroad.com/l/devsecops-evidence-pack) |

---

## Running Tests

```bash
python3 -B -m unittest discover -s tests -p "test_*.py" -v
```

---

## Upgrade to Audit-Ready Compliance Reports, CI/CD PR Gates & 24×7 Hosted MCP

- **One-Click White-Label HTML/PDF Reports + 40-Question SOC 2 / KYB Pack:** Preview the [**Interactive White-Label Compliance Dossier**](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) *(press `Cmd/Ctrl+P` in your browser to test print-ready PDF export)* and grab the [**DevSecOps & Vendor KYB Evidence Pack ($29 Solo / $59 Team)**](https://havsoul.gumroad.com/l/devsecops-evidence-pack).
- **Full 10-in-1 Engineering & Security Toolkit (Save 60%+):** Get the [**DevPulse All-Access Bundle ($99 Solo / $149 Team)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle).
- **Automated GitHub CI/CD PR Blocking Gate:** Install [**DevPulse AI-Ready PR Gate on GitHub Marketplace**](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) (`uses: allengoldon/devpulse-ai-ready-pr-gate@v1` · [Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate)).
- **24×7 Hosted Cloud MCP Monitoring (Pay-Per-Event):** Run zero-maintenance scheduled KEV/NVD scans on [Apify Store (`devpulse_labs/cisa-kev-nvd-radar-mcp`)](https://apify.com/devpulse_labs/cisa-kev-nvd-radar-mcp) or wire Claude Desktop, Cursor, and Windsurf directly to [`https://mcp.apify.com/?actors=devpulse_labs/cisa-kev-nvd-radar-mcp`](https://mcp.apify.com/?actors=devpulse_labs/cisa-kev-nvd-radar-mcp) · [GitHub Source](https://github.com/allengoldon/cisa-kev-nvd-radar-mcp).
- **Build Your Own Hardened MCP Servers:** [**MCP Production Starter Kit ($29/$49)**](https://havsoul.gumroad.com/l/mcp-production-starter-kit) — 5 Python stdlib & TypeScript MCP templates with DNS-pinned SSRF defense and PPE budget circuit breakers.
