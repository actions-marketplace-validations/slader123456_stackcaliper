# StackCaliper CLI, GitHub Action, API & Remote MCP (v1.31.0)

[![Best Coding Model](https://stackcaliper.ca/api/v1/badges/best-coding.svg)](https://stackcaliper.ca/pricing-radar/)
[![Best Reasoning Model](https://stackcaliper.ca/api/v1/badges/best-reasoning.svg)](https://stackcaliper.ca/pricing-radar/)
[![Best Writing Model](https://stackcaliper.ca/api/v1/badges/best-writing.svg)](https://stackcaliper.ca/pricing-radar/)
[![Active CISA KEV](https://stackcaliper.ca/api/v1/badges/kev-watch.svg)](https://stackcaliper.ca/deprecations/)
[![EOL Runtimes](https://stackcaliper.ca/api/v1/badges/eol-alert.svg)](https://stackcaliper.ca/deprecations/)
[![Pareto Leader](https://stackcaliper.ca/api/v1/badges/pareto-leader.svg)](https://stackcaliper.ca/pricing-radar/)
[![Snapshot Freshness](https://stackcaliper.ca/api/v1/badges/snapshot-freshness.svg)](https://stackcaliper.ca/)
[![Guard Protected](https://stackcaliper.ca/api/v1/badges/guard-protected.svg)](https://stackcaliper.ca/docs/)
[![Best Value Model](https://stackcaliper.ca/api/v1/badges/best-value-model.svg)](https://stackcaliper.ca/pricing-radar/)
[![Node 24 CI Ready](https://stackcaliper.ca/api/v1/badges/node24-ci-ready.svg)](https://stackcaliper.ca/docs/)
[![Runtime EOL Shield](https://stackcaliper.ca/api/v1/badges/runtime-eol-shield.svg)](https://stackcaliper.ca/deprecations/)
[![AI Budget Caliper](https://stackcaliper.ca/api/v1/badges/ai-budget-caliper.svg)](https://stackcaliper.ca/pricing-radar/)
[![Dedup Feed Coverage](https://stackcaliper.ca/api/v1/badges/dedup-feed-coverage.svg)](https://stackcaliper.ca/)
[![Stack Risk Card](https://stackcaliper.ca/api/v1/badges/stack-risk-card.svg)](https://stackcaliper.ca/)

**StackCaliper** tracks 2,100+ deduplicated AI model benchmarks (Coding, Writing, Reasoning), cloud compute/GPU/storage SKUs, software End-of-Life dates, and actively exploited CVEs across 714 curated official feeds (CISA KEV, OSV, NVD, FIRST EPSS, 25+ cloud & AI vendors) with 1812 A3 SVG/JSON technical charts, Shared Team Workspaces, dual-tier Atom/RSS feeds, and PR Risk Score gates in CI across 2,000+ rules via `stackcaliper-guard`.

> **Install on GitHub Marketplace:** [StackCaliper PR Cost, CVE & EOL Guard Action](https://github.com/marketplace/actions/stackcaliper-pr-cost-cve-eol-guard)  
> **Full 12-Guide Manual (Synced 1:1 With Website /docs/):** [Read Step-by-Step Guides on GitHub Wiki](https://github.com/slader123456/stackcaliper/wiki)

## Table of Contents (All 12 Guides Synced 1:1 With `/docs/` & Wiki)

- [01. Quickstart: 5-Minute GitHub Action](https://github.com/slader123456/stackcaliper/wiki/01-Quickstart-5-Minute-GitHub-Action)
- [02. Local CLI Installation, Rules & Risk Scores](https://github.com/slader123456/stackcaliper/wiki/02-Local-CLI-Installation-and-Risk-Scores)
- [03. SARIF 2.1.0 & GitHub Code Scanning](https://github.com/slader123456/stackcaliper/wiki/03-SARIF-and-GitHub-Code-Scanning)
- [04. Complete REST API Endpoint & Tenant Auditor Reference](https://github.com/slader123456/stackcaliper/wiki/04-REST-API-Complete-Endpoint-Reference)
- [05. Multi-Field Filtering, 6 Currencies & 12 Languages](https://github.com/slader123456/stackcaliper/wiki/05-Filtering-Currencies-and-12-Language-Localization)
- [06. MCP Server Setup (Cursor, Claude Desktop, Windsurf & VS Code)](https://github.com/slader123456/stackcaliper/wiki/06-MCP-Server-Setup-Cursor-Claude-Windsurf-VSCode)
- [07. AI Model Cost vs. Benchmark Pareto Methodology](https://github.com/slader123456/stackcaliper/wiki/07-AI-Model-Cost-vs-Benchmark-Methodology)
- [08. Exploited CVEs, CISA KEV & Runtime Sunset Tracking](https://github.com/slader123456/stackcaliper/wiki/08-CVE-CISA-KEV-and-Runtime-Sunset-Tracking)
- [09. Account Plans, Team Workspaces, Verified Orgs, Multi-Key Vault & 2FA](https://github.com/slader123456/stackcaliper/wiki/09-Account-Plans-Multi-Key-Vault-and-Security)
- [10. Filtered Discord, Slack, Email & Signed Webhooks](https://github.com/slader123456/stackcaliper/wiki/10-Filtered-Discord-Slack-and-Email-Webhooks)
- [11. 1812 Technical Vector Charts, JSON Workflow API & 14 Live Badges](https://github.com/slader123456/stackcaliper/wiki/11-Technical-Vector-Plates-and-Live-Repo-Badges)
- [12. Troubleshooting, Rate Limits & FAQ](https://github.com/slader123456/stackcaliper/wiki/12-Troubleshooting-Rate-Limits-and-FAQ)

## 01. Quickstart: 5-Minute GitHub Action

StackCaliper audits every Pull Request automatically before dangerous runtime EOLs, Node-20 CI sunsetting actions, exploited package pins, retired AI model SKUs, or hardcoded credentials ever reach main.

> **GitHub Marketplace Action: **[StackCaliper PR Cost, CVE & EOL Guard](https://github.com/marketplace/actions/stackcaliper-pr-cost-cve-eol-guard)

### Step 1: Add the Workflow File

Create .github/workflows/stackcaliper-guard.yml in any repository:

```yaml
name: "StackCaliper PR Guard"
on:
  pull_request:
  push:
    branches: ["main"]

permissions:
  contents: read

jobs:
  guard:
    permissions:
      contents: read
      security-events: write
    runs-on: ubuntu-24.04
    timeout-minutes: 60
    steps:
      - name: Fetch current repo code before running the check
        uses: actions/checkout@main
        with:
          persist-credentials: false

      - name: StackCaliper PR Cost, CVE & EOL Guard
        id: guard
        uses: slader123456/stackcaliper@latest
        with:
          target-path: "."
          output-format: "sarif"
          sarif-file: "stackcaliper.sarif"
          fail-on-findings: "true"

      - name: Upload SARIF report to GitHub Code Scanning
        if: always() && hashFiles('stackcaliper.sarif') != ''
        uses: github/codeql-action/upload-sarif@main
        with:
          sarif_file: "stackcaliper.sarif"
```

### Step 2: Action Inputs & Outputs

| Input | Default | Options | Purpose |
| :--- | :--- | :--- | :--- |
| `target-path` | `.` | Relative path or file | Folder or file to scan |
| `output-format` | `text` | text, json, or sarif | Output format written to stdout |
| `sarif-file` | `""` | Relative .sarif path | Optional SARIF 2.1.0 report file path |
| `fail-on-findings` | `true` | true or false | Exit non-zero when any error or warning exists |
| `live-sync` | `true` | true or false | Pull verified 15m live delta rules (zero repo upload) |
| `require-live-sync` | `false` | true or false | Fail closed if live rules endpoint is unreachable |

| Output | Example Value | Purpose |
| :--- | :--- | :--- |
| `findings-count` | `3` | Total count of findings detected |
| `risk-score` | `45` | 0-100 risk score across vulnerabilities, sunsets, and spend drift |
| `raw-risk-score` | `45` | Uncapped sum of per-finding risk points before 100 ceiling |
| `risk-grade` | `D` | Risk letter grade (A clean through F critical) |
| `remediation-sla` | `Immediate (24h)` | Recommended remediation SLA window |
| `active-rules-checked` | `2067` | Total built-in and live feed-compiled rules evaluated |
| `sarif-file` | `stackcaliper.sarif` | Written SARIF file path when sarif-file input is set |
| `live-sync-status` | `verified_ml_dsa_87` | Status of 15m live rule sync or graceful fallback |
| `live-rules-loaded` | `0` | Verified live delta rules merged during this scan |

Use slader123456/stackcaliper@latest, @v1, or @main for automatic rule and scanner updates without editing workflow files, or pin an immutable version tag or full commit SHA.

Every workflow run appends a Category Breakdown and per-finding Points table directly to the GitHub Actions Job Summary tab.

When live-sync is enabled, PR Guard pulls signed 15-minute additive delta rules from GET /api/v1/guard/live-rules with zero repository code uploaded, validates SHA-256 integrity and FIPS 204 ML-DSA-87 signatures locally, and falls back cleanly on HTTP 404 or network timeouts unless require-live-sync is true. The website scanner (POST /api/v1/guard/scan) and MCP scan_dependency_manifest share the exact same 5-category rule catalog.

### Step 3: Verify Baseline & Full-Spectrum Action Triggers Locally

```bash
# 1. Verify clean baseline exits 0 (Risk Score 0/100)
bash stackcaliper/examples/action_test_clean_baseline.sh

# 2. Verify full-spectrum CVE, EOL, Docker & AI cost triggers + SARIF 2.1.0
bash stackcaliper/examples/action_test_full_spectrum_triggers.sh

# 3. Optional: copy ready-made CI self-test workflow into any repository
cp stackcaliper/examples/test_stackcaliper_action.yml .github/workflows/test-stackcaliper-action.yml
```

## 02. Local CLI Installation, Rules & Risk Scores

Run stackcaliper-guard locally with zero network calls across 2,000+ built-in and live feed-compiled rules.

### Step 1: Clone, Build & Verify Standalone CLI

Prerequisites: Git and Cargo toolchain installed locally before compiling the standalone binary.

```bash
# Clone and build the standalone local scanner binary (zero source uploads)
git clone https://github.com/slader123456/stackcaliper.git
cargo build --release --manifest-path stackcaliper/rust-guard/Cargo.toml
./stackcaliper/rust-guard/target/release/stackcaliper-guard --version
./stackcaliper/rust-guard/target/release/stackcaliper-guard ./your-repo --format text --strict
./stackcaliper/rust-guard/target/release/stackcaliper-guard ./your-repo --format json --summary-markdown report.md
./stackcaliper/rust-guard/target/release/stackcaliper-guard ./your-repo --format sarif > stackcaliper.sarif
```

Supported flags: --format text, --format json, --format sarif, --summary-markdown report.md, --strict, --version, --help.

### Built-In & Feed-Compiled Rule Families (2067 Active Rules)

Each feed sync automatically compiles fresh ecosystem-scoped rules alongside core checks so Pull Request reviews keep pace with newly disclosed CVEs, package deprecations, secret prefixes, and cloud configuration traps.

| Rule / Family | Category | Severity | What It Catches |
| :--- | :--- | :--- | :--- |
| `SC-SEC-001 / SC-CRED-*` | `secrets_credentials` | `error` | Committed API keys, tokens, webhook URLs, and private keys (+25 pts) |
| `SC-CVE-001 / SC-ADV-*` | `advisories` | `error / warning` | Exploited package and container pins across PyPI, npm, Go, Rust, Maven, Kubernetes, Docker |
| `SC-PAY-001 / SC-EOL-*` | `eol_sunsets` | `error / warning` | Sunsetting payment rails, EOL Python/Node/OS/database containers, and framework tags |
| `SC-AI-001 / SC-MODEL-*` | `ai_cost_drift` | `error / warning` | Retired and high-spend hardcoded LLM identifiers (gpt-3.5-turbo, claude-2.0, text-davinci-003) |
| `SC-CI-* / SC-IAC-* / SC-CWE-*` | `iac_ci_security` | `error / warning` | Multi-language CWE Top 25 & OWASP code/markup sinks, untrusted CI expressions, malformed edge configs, and IaC privilege flags |

### Risk Score & SLA Calculation

- **Formula: **min(100, errors * 25 + warnings * 10 + info * 3) (both capped risk_score and uncapped raw_score emitted).
- **Category Breakdown: **JSON and Markdown outputs report rules_checked, findings, and points per category.
- **Grades: **0 = A, 1-19 = B, 20-44 = C, 45-69 = D, 70-100 = F.
- **SLA Windows: **Credential and critical advisory findings trigger Immediate (24h); other errors trigger Urgent (7d); warnings trigger Planned (30d).

## 03. SARIF 2.1.0 & GitHub Code Scanning

Running sarif output emits a compliant SARIF 2.1.0 report with MITRE CWE v5.1 (external/cwe/cwe-NNN) and OWASP tags, security-severity scores, Markdown help cards, file paths, start line numbers, and remediation guidance.

### Upload Annotations Directly Into Pull Requests

Example workflow link: [examples/github_workflow_sarif.yml](https://github.com/slader123456/stackcaliper/blob/main/examples/github_workflow_sarif.yml)

```yaml
name: "StackCaliper PR Security & Cost Gate"

on:
  pull_request:
  push:
    branches: ["main"]

permissions:
  contents: read

jobs:
  stackcaliper-guard:
    permissions:
      contents: read
      security-events: write
    runs-on: ubuntu-24.04
    timeout-minutes: 60
    steps:
      - name: Check out repository
        uses: actions/checkout@main
        with:
          persist-credentials: false

      - name: Run StackCaliper Guard Action
        id: guard
        uses: slader123456/stackcaliper@latest
        with:
          target-path: "."
          output-format: "sarif"
          sarif-file: "stackcaliper.sarif"
          fail-on-findings: "true"

      - name: Upload SARIF report to GitHub Code Scanning
        if: always() && hashFiles('stackcaliper.sarif') != ''
        uses: github/codeql-action/upload-sarif@main
        with:
          sarif_file: "stackcaliper.sarif"

      - name: Print Risk Score & SLA
        if: always()
        env:
          FINDINGS_COUNT: ${{ steps.guard.outputs.findings-count }}
          RISK_SCORE: ${{ steps.guard.outputs.risk-score }}
          RISK_GRADE: ${{ steps.guard.outputs.risk-grade }}
          REMEDIATION_SLA: ${{ steps.guard.outputs.remediation-sla }}
        run: |
          echo "Count: ${FINDINGS_COUNT}"
          echo "Risk Score: ${RISK_SCORE}/100 (${RISK_GRADE})"
          echo "Remediation SLA: ${REMEDIATION_SLA}"
```

GitHub displays SARIF findings inline on the exact diff lines inside Pull Requests and tracks resolution status over time under Security -> Code scanning alerts.

## 04. Complete REST API Endpoint & Tenant Auditor Reference

Base URL: [https://stackcaliper.ca](https://stackcaliper.ca) | Machine-Readable OpenAPI 3.1 Spec: [https://stackcaliper.ca/openapi.json](openapi.json)

Send your active API key via Authorization: Bearer sc_live_... across all data, AI, Foundry, and Tenant Auditor endpoints (2,100+ deduplicated records across 714 curated feeds, 1,900+ diffs, and official vendor patch links).

### Intelligence, Rendering & Metadata Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Public service availability and refresh cycle status |
| `GET` | `/api/v1/auth/verify` | Verify Bearer sc_live_* key or session tier, RPM limit, and capabilities |
| `GET` | `/api/v1/currencies` | Supported ISO 4217 currencies (CAD default + USD, EUR, GBP, AUD, JPY) and FX rates |
| `GET` | `/api/v1/languages` | 12 supported UI & API display locales (including RTL Arabic) |
| `GET` | `/api/v1/site-config` | Dynamic public banner, pricing tiers, currency, and language defaults |
| `GET` | `/api/v1/catalog` | Multi-filter catalog across 2,100+ models, cloud SKUs, EOLs, and CVEs (Bearer key required) |
| `GET` | `/api/v1/diffs` | Priority-sorted 1,900+ diffs (critical exploits and sunsets first; Bearer key required) |
| `GET` | `/api/v1/advisories` | Security and runtime deprecation advisories (CISA KEV, EPSS, EOL; Bearer key required) |
| `GET` | `/api/v1/pricing/estimate` | Live monthly token cost estimation across providers (Bearer key required) |
| `GET` | `/api/v1/benchmarks/recommend` | Pareto Coding/Writing/Reasoning recommender with savings delta (Bearer key required) |
| `GET` | `/api/v1/foundry/render` | Authenticated SVG or Pro+ workflow JSON render across 1812 charts (Bearer key required) |
| `POST` | `/api/v1/tenant/audit` | Enterprise Cloud Tenant Cost & Risk Auditor (read-only manifests/CSV/TSV/CLI; raw secrets rejected with HTTP 400) |
| `GET` | `/api/v1/badges/{id}.svg` | Render any of 14 live repository telemetry SVG badges |
| `GET / HEAD` | `/api/v1/guard/live-rules` | Signed 15-minute additive PR Guard delta rules with CWE/OWASP metadata and ETag/304 sync (public, zero repo upload) |
| `POST` | `/api/v1/guard/scan` | In-memory PR Guard & CWE scanner for manifests, workflows, IaC, markup, or code snippets (Bearer key or session; rejects raw secrets) |
| `GET / HEAD` | `/feed.xml` | Public preview Atom 1.0 RSS feed (15 stratified rows; supports ?currency= and ?lang=) |
| `GET / HEAD` | `/api/v1/feed.xml` | Public preview Atom 1.0 RSS API alias (15 stratified rows) |
| `GET / HEAD` | `/api/v1/feed/live.xml` | Full Standard+ subscriber Atom 1.0 feed with official vendor fix URLs (Bearer key or session) |
| `GET / HEAD` | `/api/v1/feed/pro.xml` | Alias for full Standard+ subscriber Atom 1.0 feed (Bearer key or session) |
| `GET / HEAD` | `/feed/s/{feed_token}.xml` | Rotatable private RSS reader URL for Standard+ accounts (no Bearer header required) |
| `POST` | `/mcp` | Streamable HTTP MCP JSON-RPC 2.0 endpoint (Bearer key required on tools/call) |

### Authenticated Account, Team, Verified Org & Security Endpoints

| Method | Path | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/auth/register` | Public | Create account (12+ char strong password) and issue initial API key |
| `POST` | `/api/v1/auth/login` | Public | Authenticate with optional 6-digit TOTP or recovery code challenge |
| `POST` | `/api/v1/auth/forgot-password` | Public | Anti-enumeration password reset email dispatch (15m single-use token) |
| `POST` | `/api/v1/auth/reset-password` | Public | Complete password reset (blocks reuse of last 5 passwords) |
| `GET` | `/api/v1/account/me` | Session | Inspect active tier, org verification, team seats, alert filters, and key vault |
| `POST` | `/api/v1/account/password` | Session | Change password while signed in (blocks reuse of last 5 passwords) |
| `POST` | `/api/v1/account/keys/create` | Paid Session | Create extra labeled sc_live_* integration key (up to 10/account) |
| `POST` | `/api/v1/account/keys/revoke` | Paid Session | Revoke individual integration key immediately (HTTP 401) |
| `POST` | `/api/v1/account/keys/rotate` | Session | Rotate compromised primary API key immediately |
| `POST` | `/api/v1/account/feed-token/rotate` | Paid Session | Rotate private RSS/Atom reader feed token immediately |
| `POST` | `/api/v1/account/alerts` | Session | Save Email, Discord, Slack, and signed HTTPS webhook filter rules |
| `POST` | `/api/v1/account/alerts/test` | Session | Dispatch test alert matching current filter settings |
| `POST` | `/api/v1/account/team/invite` | Paid Session | Invite teammate to Shared Team Workspace (3/5/15/25+ seats) |
| `GET` | `/api/v1/account/team/invite-info` | Public | Inspect workspace invitation token details before sign-in |
| `POST` | `/api/v1/account/team/accept` | Session | Accept single-use workspace invite token while signed in |
| `POST` | `/api/v1/account/team/limits` | Paid Session | Configure per-member RPM, key count, daily quota, or charts access cap |
| `POST` | `/api/v1/account/team/remove` | Paid Session | Remove teammate or cancel pending invitation immediately |
| `POST` | `/api/v1/account/team/leave` | Session | Leave Shared Team Workspace and revert to personal plan |
| `POST` | `/api/v1/account/team/org/claim` | Paid Session | Claim corporate Organization Name and generate DNS/email challenge |
| `POST` | `/api/v1/account/team/org/verify` | Paid Session | Verify domain ownership via @domain 6-digit email code or DNS TXT |
| `POST` | `/api/v1/account/team/org/remove` | Paid Session | Release Organization association with explicit 2-step confirm=true |
| `POST` | `/api/v1/account/2fa/setup` | Session | Generate pending TOTP 2FA secret and QR code SVG |
| `POST` | `/api/v1/account/2fa/enable` | Session | Confirm 6-digit authenticator code and issue 8 XXXX-XXXX recovery codes |
| `POST` | `/api/v1/account/2fa/disable` | Session | Disable TOTP 2FA using password plus active TOTP or recovery code |
| `POST` | `/api/v1/account/custom-plan` | Public / Session | Submit Custom / Enterprise seat & feed inquiry |

### Enterprise Cloud Tenant Cost & Risk Auditor

Enterprise & Custom plans can submit read-only Azure, AWS, GCP, or OCI resource manifests or zero-format CSV/TSV/CLI exports via POST /api/v1/tenant/audit (raw secrets are rejected before parsing with HTTP 400).

```bash
# 1. Submit sanitized read-only JSON inventory (zero secrets; rejects secrets with HTTP 400)
curl -s -X POST -H "Authorization: Bearer sc_live_your_enterprise_key" \
  -H "Content-Type: application/json" \
  -d '{"provider": "azure", "currency": "CAD", "resources": [{"service": "Azure Cobalt 100 ARM64 D4ps v6", "units": 4, "monthly_hours": 720}]}' \
  "https://stackcaliper.ca/api/v1/tenant/audit"

# 2. Or paste zero-format CSV, TSV, pipe table, or CLI output directly via raw_text
curl -s -X POST -H "Authorization: Bearer sc_live_your_enterprise_key" \
  -H "Content-Type: application/json" \
  -d '{"provider": "multi", "currency": "CAD", "raw_text": "provider,sku,monthly_spend_usd,runtime\\nazure,Azure AKS,280,Kubernetes 1.30\\naws,AWS EC2 Graviton4 c8g.2xlarge,340,Amazon Linux 2023"}' \
  "https://stackcaliper.ca/api/v1/tenant/audit"
```

## 05. Multi-Field Filtering, 6 Currencies & 12 Languages

Every list endpoint supports stackable query parameters across nested attributes, numeric floors, sorting, currency conversion, and 12-language localization.

### Multi-Field Query Parameters

| Parameter | Example | Description |
| :--- | :--- | :--- |
| `q` | `?q=coding tools` | Multi-token search across top-level and nested record/diff attributes |
| `attr.<key> / <key>` | `?attr.capabilities=vision` | Match any nested attribute directly (comma-separated OR list) |
| `min_coding / min_writing / min_reasoning / min_value` | `?min_coding=70` | Minimum AI capability benchmark score (0..100) |
| `min_cvss / min_epss` | `?min_cvss=8&min_epss=0.5` | Minimum CVSS severity and FIRST EPSS probability thresholds |
| `min_context / max_price / max_output_price` | `?min_context=200000&max_output_price=15` | Context length floor and output token price ceiling |
| `field` | `?field=primary_price_usd` | Filter /api/v1/diffs by changed attribute or field name |
| `vertical / category` | `?vertical=cloud_ai_pricing` | Filter by cloud_ai_pricing, runtime_deprecations, or security_advisories |
| `provider` | `?provider=Anthropic,OpenAI` | Exact or comma-separated vendor/provider match |
| `severity / status` | `?severity=critical,high` | Filter by critical, high, medium, low, info or active/deprecated/retired |
| `ecosystem` | `?ecosystem=pypi` | Filter vulnerability advisories by package ecosystem (pypi, npm, cargo, go, container) |
| `change_type` | `?change_type=modified` | Diff event filter: added, modified, deprecated, removed |
| `only_kev` | `?only_kev=true` | Restrict advisories strictly to CISA Known Exploited Vulnerabilities |
| `sort / order / limit / offset` | `?sort=cvss_score&order=desc&limit=100` | Custom sort key, order (asc/desc), and pagination window (Paid plans allow offset > 0) |
| `currency` | `?currency=CAD` | Live FX conversion across CAD (default), USD, EUR, GBP, AUD, JPY |
| `lang` | `?lang=fr` | Localized field labels, summaries, and Content-Language across 12 locales |

### Authenticated REST & JavaScript Query Examples

```bash
# 1. Benchmark lookup converted to CAD in your chosen language (Bearer key required)
curl -s -H "Authorization: Bearer sc_live_your_key_here" \
  "https://stackcaliper.ca/api/v1/benchmarks/recommend?task=coding&input_millions=25&output_millions=5&currency=CAD&lang=en&current_sku=claude-sonnet-4-6"

# 2. Paid key query filtering models by vision support and cost ceiling
curl -s -H "Authorization: Bearer sc_live_your_key_here" \
  "https://stackcaliper.ca/api/v1/catalog?attr.capabilities=vision&min_coding=70&max_output_price=15&currency=CAD"

# 3. Paid security query filtering actively exploited KEV items only
curl -s -H "Authorization: Bearer sc_live_your_key_here" \
  "https://stackcaliper.ca/api/v1/advisories?q=netscaler&min_epss=0.5&only_kev=true&currency=CAD"
```

```javascript
// Fetch filtered AI pricing rows using an authenticated bearer key
const res = await fetch("https://stackcaliper.ca/api/v1/catalog?vertical=cloud_ai_pricing&provider=Anthropic&currency=CAD&lang=fr", {
  headers: { Authorization: "Bearer sc_live_your_key_here" }
});
const data = await res.json();
console.log(data.records);
```

### Supported Currencies (CAD Default) & 12 Display Languages

Currencies supported: CAD (default), USD, EUR, GBP, AUD, and JPY. Languages supported: en, fr, es, de, pt, it, nl, ja, ko, zh, hi, ar (Arabic enables automatic RTL layout). Invalid codes strictly return HTTP 400.

## 06. MCP Server Setup (Cursor, Claude Desktop, Windsurf & VS Code)

StackCaliper hosts a public Streamable HTTP Model Context Protocol endpoint speaking JSON-RPC 2.0 at https://stackcaliper.ca/mcp. An active Authorization: Bearer sc_live_... header is required on every tools/call request (anonymous calls return JSON-RPC -32001).

### Cursor (.cursor/mcp.json)

```json
{
  "mcpServers": {
    "stackcaliper": {
      "url": "https://stackcaliper.ca/mcp",
      "headers": {
        "Authorization": "Bearer sc_live_your_key_here"
      }
    }
  }
}
```

### VS Code Copilot (.vscode/mcp.json)

```json
{
  "servers": {
    "stackcaliper": {
      "type": "http",
      "url": "https://stackcaliper.ca/mcp",
      "headers": {
        "Authorization": "Bearer sc_live_your_key_here"
      }
    }
  }
}
```

### Windsurf (~/.codeium/windsurf/mcp_config.json) & Claude Desktop

```json
{
  "mcpServers": {
    "stackcaliper": {
      "serverUrl": "https://stackcaliper.ca/mcp",
      "headers": {
        "Authorization": "Bearer sc_live_your_key_here"
      }
    }
  }
}
```

### All 16 Available MCP Tools (Matched to tools/list Schema)

| Tool | Accepted Parameters | Purpose |
| :--- | :--- | :--- |
| `query_sku_diffs` | `vertical, category, provider, severity, field, min_cvss, min_epss, q, only_kev, lang` | Filter live pricing changes, sunsets, and exploited CVEs |
| `estimate_workload_cost` | `input_millions (req), output_millions (req), currency, lang` | Estimate monthly model spend in CAD or any supported currency |
| `recommend_model_for_task` | `task (coding\|writing\|reasoning\|value\|cheap), input_millions, output_millions, monthly_budget_usd, current_sku, currency, lang` | Rank top models by Pareto Value Score with baseline savings delta |
| `audit_cve_and_eol` | `ecosystem, severity, min_cvss, min_epss, q, query, only_kev, lang` | Inspect exploited KEVs, package advisories, and runtime sunsets |
| `render_architecture_blueprint` | `preset, theme (archival\|instrument), format (svg\|json), provider, currency, lang` | Render any of 1812 charts (8 samples on Sandbox; full Pro+ unlock) |
| `search_catalog_records` | `q, vertical, category, provider, severity, status, unit, ecosystem, only_kev, sort, order, limit, offset, currency, lang` | Search and filter all catalog verticals across AI models, cloud SKUs, CVEs, and EOLs |
| `get_record_detail` | `record_id, query, currency, lang` | Inspect full multi-currency pricing, benchmarks, diffs, and links for one record |
| `plan_runtime_eol_migrations` | `q, provider, category, within_days, include_expired, limit, currency, lang` | Generate countdown-sorted runtime EOL upgrade windows and targets |
| `compare_cloud_infrastructure_tco` | `resource_category, provider, q, instances, monthly_hours, storage_tb, egress_tb, limit, currency, lang` | Compare normalized monthly GPU, VM, DB, and storage+egress TCO |
| `compare_ai_models_head_to_head` | `models (req, 2-6), input_millions, output_millions, task, currency, lang` | Compare 2 to 6 AI models side-by-side on spend, scores, and baseline delta |
| `scan_dependency_manifest` | `filename (req), content (req), currency, lang` | In-memory PR Guard scan returning Risk Score, grade, SLA, and findings (Secret Guard protected) |
| `list_pr_guard_rules` | `category, scope, level, q, limit, offset` | Browse and filter active built-in and feed-compiled PR Guard checks |
| `list_chart_presets` | `group, q, provider, only_free_samples, limit, offset` | Discover all 1812 A3 chart presets and the 8 free sample slugs |
| `get_live_badge_and_feed_links` | `badge_id, include_svg, include_feed_preview, currency, lang` | Fetch localized Markdown/HTML snippets, SVGs, and Atom feed URLs for all 14 badges |
| `inspect_account_entitlements` | `currency, lang` | Inspect caller tier, RPM/daily quota, unlocked modules, and live poll stamp |
| `audit_cloud_tenant_manifest` | `provider, environment, resources, raw_text, currency` | Enterprise/Custom Cloud Tenant Cost & Risk Auditor across Azure, AWS, GCP, and OCI |

### MCP Resources (8 Static + 2 Templates) & Guided Prompts (6)

Protocol discovery is served dynamically at https://stackcaliper.ca/.well-known/mcp.json. Static resources include 6 public endpoints (meta/overview, meta/currencies, meta/languages, meta/openapi-summary, foundry/free-samples, feeds/public-preview) plus 2 Bearer-protected endpoints (intel/kev-active, guard/rule-categories), 2 SVG URI templates (badges/{badge_id}, foundry/samples/{preset}), and 6 workflow prompts (audit-repo-dependencies, optimize-llm-spend, plan-eol-migrations, triage-cisa-kev, compare-cloud-tco, audit-cloud-tenant). Also supports ping and notifications/cancelled.

## 07. AI Model Cost vs. Benchmark Pareto Methodology

StackCaliper combines public provider rate cards with verified coding, writing, and reasoning evaluations (Aider, SWE-bench, Chatbot Arena / Elo) so engineering teams maximize capability per dollar instead of sorting blindly by raw token rate.

### How StackCaliper Computes Your Pareto Recommendation

1. **Monthly Workload Spend: **`Monthly_USD = (input_millions * input_price_usd) + (output_millions * output_price_usd)` converted live into CAD or your chosen display currency.
2. **Task Capability Score: **Normalized 0-100 score from coding_score, writing_score, or reasoning_score.
3. **Pareto Value Score: **`Value_Score = Task_Score / (1 + ln(1 + Monthly_USD))`
4. **Savings Comparison vs. Current Baseline: **Pass current_sku to compute exact monthly currency savings and percentage delta.

## 08. Exploited CVEs, CISA KEV & Runtime Sunset Tracking

StackCaliper merges vulnerability advisories and runtime sunset dates into one severity-ranked feed refreshed every 15 minutes via conditional HTTP caching (ETag / Last-Modified).

### Sources Aggregated & Public Preview vs. Paid Unlock

- **Security Feeds: **CISA Known Exploited Vulnerabilities (KEV), MITRE CWE v5.1 & 2026 CWE Top 25, OWASP 2025/API/LLM/CI-CD taxonomies, FIRST EPSS exploit probabilities, NIST NVD, and OSV.dev ecosystem packages.
- **Lifecycle Feeds: **Python release PEPs, Node.js LTS, Go, Rust, .NET, Ubuntu/Alpine/Debian containers, Kubernetes, databases, and retiring AI model IDs.
- **Sandbox (free) keys: **Receive up to 15 stratified preview rows per query with remediation_locked: true and zero offset scraping (offset > 0 returns HTTP 403).
- **Paid Plans (Standard+): **Unlock all 2,100+ deduplicated records across 714 feeds, full CVE metadata, and clickable official vendor remediation links.

## 09. Account Plans, Team Workspaces, Verified Orgs, Multi-Key Vault & 2FA

Each paid plan cumulatively includes all capabilities from the tiers below it. Compare interactive bundles on the Plans page or manage keys, workspaces, Verified Organization domain claims, alerts, and 2FA inside My Account.

### Cumulative Plan Tiers (Default Display Currency: CAD)

| Plan | Monthly (USD / approx CAD) | Rate Limit | Team Seats | Keys | Cumulative Capabilities |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `sandbox` | $0 / CA$0 | 30 RPM | 1 seat | 1 key | 15-row sample preview, calculator, 8 sample charts, PR Guard CLI & Action |
| `standard` | $19 / ~CA$27/mo | 300 RPM | 3 seats | 3 keys | Everything in Sandbox + 100% AI pricing, benchmarks & cloud CSV/JSON + Email digests |
| `pro` | $39 / ~CA$55/mo | 600 RPM | 5 seats | 5 keys | Everything in Standard + all 1812 A3 Charts (3,624 SVGs + JSON API), Remote MCP & Slack/Discord |
| `enterprise` | $99 / ~CA$140/mo | 1,800 RPM | 15 seats | 10 keys | Everything in Pro + full CISA KEV fix URLs, Org domain verification & Tenant Cost/Risk Auditor |
| `custom` | Tailored Quote | 5,000+ RPM | 25+ seats | Configurable | Everything in Enterprise + bespoke custom seat/RPM overrides, custom feeds & CAD invoicing |

### Shared Team Workspaces, Verified Organizations & Per-Member Limits

- **Team Invites: **Create 7-day single-use workspace links or emails via POST /api/v1/account/team/invite and assign granular per-member RPM, key, daily request, and chart limits via /api/v1/account/team/limits.
- **Verified Organization Domain Ownership: **Claim your company domain via /api/v1/account/team/org/claim and verify via a 6-digit @yourdomain email code or _stackcaliper-verify DNS TXT record so team seats inherit the Verified Org badge.
- **Multi-Key Vault & Security: **Issue up to 10 labeled integration keys (/keys/create), revoke keys individually (/keys/revoke), enforce 1-hour browser sessions and last-5 password history, and enable QR TOTP 2FA with 8 backup recovery codes.

## 10. Filtered Discord, Slack, Email & Signed Webhooks

Route high-signal alerts only for matching vendors, categories, severities, and CISA KEV status instead of noisy channel firehoses.

### Alert Filter Controls (POST /api/v1/account/alerts)

| Field | Example | Effect |
| :--- | :--- | :--- |
| `enabled` | `true` | Master toggle to pause or resume all automatic 15-minute live alerts |
| `categories` | `["security_advisories", "cloud_ai_pricing"]` | Restrict alerts to selected verticals (empty list matches all verticals) |
| `min_severity` | `"high"` | Suppress lower-urgency noise (all, info, low, medium, high, critical) |
| `only_kev` | `true` | Deliver security alerts strictly for CISA KEV exploited vulnerabilities |
| `providers` | `["anthropic", "microsoft"]` | Optional case-insensitive provider watchlist (empty matches all providers) |
| `keywords` | `["netscaler", "anthropic", "urllib3"]` | Case-insensitive keyword filter matching summary, title, provider, notes, or SKU |
| `max_alerts_per_hour` | `12` | Per-account hourly live delivery cap (1 to 60 alerts per hour) |

Supported channels: Email digests (alerts@stackcaliper.ca), Discord embeds, Slack Block Kit cards, and HMAC-SHA256 signed custom HTTPS webhooks (X-StackCaliper-Signature). Outbound targets strictly enforce public HTTPS with loopback and private IP blocking.

## 11. 1812 Technical Vector Charts, JSON Workflow API & 14 Live Badges

StackCaliper generates 1812 deterministic A3 landscape technical charts (3,624 Archival Light & Instrument Dark SVGs + &format=json workflow endpoints) grouped evenly across 4 engineering domains (453 charts each), plus 14 live README badges.

### 4 Chart Domains & Live JSON Workflow Query

- **AI Benchmarks (453 charts): **Pareto coding/writing/reasoning frontiers, SWE-bench/Aider/Elo heatmaps, switch savings waterfalls.
- **Security & CVEs (453 charts): **CISA KEV vs EPSS matrices, CVSS distributions, supply-chain and edge patch backlogs.
- **Runtime Sunsets (453 charts): **Python, Node, Go, Rust, Kubernetes, container OS, and database EOL timelines.
- **Cloud & FinOps (453 charts): **Multi-currency FX drift, regional GPU & storage/egress TCO, and 714-feed telemetry topologies.

```bash
# Fetch structured chart JSON for CI or dashboards (Pro, Enterprise, or Custom)
curl -s -H "Authorization: Bearer sc_live_your_key_here" \
  "https://stackcaliper.ca/api/v1/foundry/render?preset=ai-coding-pareto-frontier&format=json&provider=Anthropic&currency=CAD"
```

### Embed Any of the 14 Live Badges in Markdown

```markdown
[![Best Coding Model](https://stackcaliper.ca/api/v1/badges/best-coding.svg)](https://stackcaliper.ca/pricing-radar/)
[![Best Reasoning Model](https://stackcaliper.ca/api/v1/badges/best-reasoning.svg)](https://stackcaliper.ca/pricing-radar/)
[![Best Writing Model](https://stackcaliper.ca/api/v1/badges/best-writing.svg)](https://stackcaliper.ca/pricing-radar/)
[![Active CISA KEV](https://stackcaliper.ca/api/v1/badges/kev-watch.svg)](https://stackcaliper.ca/deprecations/)
[![EOL Runtimes](https://stackcaliper.ca/api/v1/badges/eol-alert.svg)](https://stackcaliper.ca/deprecations/)
[![Pareto Leader](https://stackcaliper.ca/api/v1/badges/pareto-leader.svg)](https://stackcaliper.ca/pricing-radar/)
[![Snapshot Freshness](https://stackcaliper.ca/api/v1/badges/snapshot-freshness.svg)](https://stackcaliper.ca/)
[![Guard Protected](https://stackcaliper.ca/api/v1/badges/guard-protected.svg)](https://stackcaliper.ca/docs/)
[![Best Value Model](https://stackcaliper.ca/api/v1/badges/best-value-model.svg)](https://stackcaliper.ca/pricing-radar/)
[![Node 24 CI Ready](https://stackcaliper.ca/api/v1/badges/node24-ci-ready.svg)](https://stackcaliper.ca/docs/)
[![Runtime EOL Shield](https://stackcaliper.ca/api/v1/badges/runtime-eol-shield.svg)](https://stackcaliper.ca/deprecations/)
[![AI Budget Caliper](https://stackcaliper.ca/api/v1/badges/ai-budget-caliper.svg)](https://stackcaliper.ca/pricing-radar/)
[![Dedup Feed Coverage](https://stackcaliper.ca/api/v1/badges/dedup-feed-coverage.svg)](https://stackcaliper.ca/)
[![Stack Risk Card](https://stackcaliper.ca/api/v1/badges/stack-risk-card.svg)](https://stackcaliper.ca/)
```

## 12. Troubleshooting, Rate Limits & FAQ

### Frequently Asked Questions

| Question / Error | Resolution |
| :--- | :--- |
| `401 api_key_required / -32001` | Send Authorization: Bearer sc_live_... across all REST data/Foundry/Tenant routes and MCP tools/call requests (query parameters like ?api_key= return 401 api_key_in_query_forbidden). Free sandbox keys show 15 sample rows without offset pagination. |
| `401 invalid_or_revoked_api_key / 403 pro_tier_required` | Verify key health via GET /api/v1/auth/verify or My Account -> Verify Key Live. Ensure the key was issued for the active host; non-sample presets, &format=json, and &provider= require Pro, Enterprise, or Custom. |
| Why did my portal session sign out after 1 hour? | Browser sessions expire automatically every 60 minutes (3600s) for credential hygiene, refreshing the page and clearing stored session state with a notification. |
| How do I check remaining rate limits? | Inspect HTTP response headers X-RateLimit-Limit, X-RateLimit-Remaining, and Retry-After (sent on HTTP 429). |
| `400 raw_credentials_rejected / webhook SSRF` | Tenant Auditor rejects raw secret keys/passwords before parsing; outbound alert webhooks require public https:// hosts (loopback and private IPs return HTTP 400). |
| `400 password_recently_used` | Choose a 12+ character passphrase with mixed case, digit, and symbol not matching any of your last 5 passwords. |
| How fast does live intelligence refresh? | Upstream AI pricing, CISA KEV, EPSS, OSV, NVD, FX rates, and EOL schedules poll conditionally every 15 minutes at the edge with snapshot archival. |
| Need support or want to request a new upstream feed? | Email support@stackcaliper.ca or open an issue at https://github.com/slader123456/stackcaliper/issues. |

## Runnable Code Examples & Resources

- **12-Guide Official Wiki:** [https://github.com/slader123456/stackcaliper/wiki](https://github.com/slader123456/stackcaliper/wiki)
- **Runnable Code Examples ([`examples/`](https://github.com/slader123456/stackcaliper/tree/main/examples)):**
  - [`examples/python_client.py`](examples/python_client.py) (zero-dependency Python REST + MCP client)
  - [`examples/node_mcp_and_rest.mjs`](examples/node_mcp_and_rest.mjs) (Node 22+ native fetch client)
  - [`examples/curl_cookbook.sh`](examples/curl_cookbook.sh) (filtered queries, recommender, alerts, badges)
  - [`examples/github_workflow_sarif.yml`](examples/github_workflow_sarif.yml) (SHA-pinned SARIF upload workflow)
  - [`examples/test_stackcaliper_action.yml`](examples/test_stackcaliper_action.yml), [`examples/action_test_clean_baseline.sh`](examples/action_test_clean_baseline.sh), [`examples/action_test_full_spectrum_triggers.sh`](examples/action_test_full_spectrum_triggers.sh)
- **Live Dashboard:** https://stackcaliper.ca
- **Cumulative Plans & Bundles:** https://stackcaliper.ca/plans/
- **API & CI Docs:** https://stackcaliper.ca/docs/
- **OpenAPI 3.1 Spec:** [`openapi.json`](openapi.json)
- **Public Preview Atom Feed:** https://stackcaliper.ca/feed.xml
- **Report Bugs or Suggest Feeds:** [Open a GitHub Issue](https://github.com/slader123456/stackcaliper/issues)
