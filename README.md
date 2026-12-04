<div align="center">

<img src="web/public/logo.svg" width="88" alt="LARVA logo" />

# LARVA

**Self-hosted multi-agent autonomous penetration testing & purple-team console.**

[![License](https://img.shields.io/github/license/LARV-DEV/LARVA?color=6b34db)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/LARV-DEV/LARVA?color=6b34db)](go.mod)
[![CI](https://img.shields.io/github/actions/workflow/status/LARV-DEV/LARVA/ci.yml?branch=main&label=CI&color=6b34db)](.github/workflows/ci.yml)

[Quick Start](#quick-start) · [Interface Preview](#interface-preview) · [Architecture](#architecture) · [Core Capabilities](#core-capabilities) · [Lab & OpSec](#lab-controlled-egress--stealth-opsec) · [Automation & CI/CD](#automation-api-keys--cicd) · [Security](SECURITY.md)

</div>

---

**LARVA** is a self-hosted, evidence-first offensive security platform built in **Go + Next.js + PostgreSQL**.
Instead of acting as a thin chat wrapper around a scanner, LARVA orchestrates specialized autonomous agents (**Goal Decomposer → Planner → Parallel Workers → Retester → Reporter**) backed by two linked graphs (an **Asset Graph** and an **Exploration Graph**), a built-in **MITM recording proxy**, an **authenticated Playwright Browser MCP**, live **Internet & CVE research**, and strict **human-in-the-loop safety & OpSec controls**.

> **Authorized use only.** LARVA is built for authorized penetration testing, bug bounty programs, purple-team simulations, and isolated security laboratories.

---

## Interface Preview

*(All screenshots below use synthetic `acme.com` demo data via `NEXT_PUBLIC_MOCK=1`.)*

| Dashboard & Live Token Telemetry | Smart MITM Traffic Classification |
| :---: | :---: |
| ![LARVA Dashboard](docs/images/larva-dashboard.png) | ![LARVA Traffic](docs/images/larva-traffic.png) |
| **Findings & One-Click KPI Triage** | **4-Tab Asset Sync Workbench** |
| ![LARVA Findings](docs/images/larva-findings.png) | ![LARVA Asset Sync](docs/images/larva-asset-sync.png) |
| **LLM Failover Pool & NVIDIA NIM** | **Authenticated Browser MCP** |
| ![LARVA LLM Pool](docs/images/larva-llm-pool.png) | ![LARVA Browser MCP](docs/images/larva-mcp-session.png) |

---

## Architecture

```mermaid
flowchart LR
    UI["Next.js Console\n127.0.0.1:8787"] --> API["LARVA Go Server\nAuth · PAT (lrv_) · CORS · Headers"]
    API --> PG["PostgreSQL\nAssets · Exploration Graph · Secrets (AES-GCM)"]
    API --> Pool["Resilient LLM Pool\nFailover · NVIDIA NIM Pacing · 429 Jitter"]
    API --> Agents["Multi-Agent Engine\nPlanner · Workers · MainAgent · Retester · Reporter"]
    Agents --> Skills["26 Security Skills + CLI Tools\nnuclei · httpx · ffuf · sqlmap · dalfox · interactsh"]
    Agents --> Research["Internet & CVE Intel\nDuckDuckGo (ddgs) · NVD · EPSS · KEV · Nuclei"]
    Agents --> Browser["Playwright Browser MCP\nIsolated Chromium + Firefox/HAR Auth Session"]
    Agents --> Proxy["MITM Recording Proxy\n127.0.0.1:8788 · Rewrite Rules · Traffic → Fact"]
    API --> Sync["Asset Sync Workbench\ncrt.sh · subfinder · httpx · Nmap · OpenAPI · Traffic"]
    API --> Reports["Exports & Alerts\nSARIF 2.1.0 · Bounty Pack · HTML/PDF · Slack · Discord"]
```

---

## Core Capabilities

### 1. Disciplined Multi-Agent Engine
- **Code-owned operational doctrine (`agent/doctrine.go`):** every model is instructed to inspect installed **Skills** (`/app/skills/*/SKILL.md`) and specialized CLI/MCP tools first, proactively research discovered software versions/CVEs/errors via **`web_search`** and **`cve_intel.py`**, and verify every candidate reproducibly before reporting.
- **Closed-loop evidence graphs:** every discovered host, endpoint, observation (`fact`), and confirmed vulnerability (`finding`) stays linked to its proving HTTP exchange or command trace.
- **Outcome Scorecard & RSI Lessons:** tracks task outcomes and extracts reusable operational lessons per task.

### 2. Resilient Multi-Model LLM Pool
- **Automatic failover across providers:** supports OpenAI-compatible gateways, Anthropic, **NVIDIA NIM** (with built-in model quick-picks, `+ Model` key cloning, and automatic `1 req/s · 30 req/min` client-side pacing), DeepSeek, and keyless local **Ollama**.
- **Rate-limit resilient:** jittered exponential backoff (`2s → 4s → 8s → 16s`) for transient `429 Too Many Requests`, and smart circuit-breaker protection that never locks out the last healthy profile on temporary rate bursts.

### 3. Asset Sync Workbench (`Function → Asset sync`)
- **Passive Recon (zero API key):** discovers subdomains via **`crt.sh`** (Certificate Transparency) + **`subfinder`**, optionally probes live web apps with **`httpx`** (status, title, tech stack, IP), and deduplicates into **Assets**.
- **Universal Scan & API Importer:** auto-detects and imports **Nmap XML (`-oX`)**, **OpenAPI / Swagger JSON** (extracting every API endpoint, method, and parameter), **httpx / subfinder / katana JSONL**, and plain URL/domain/IP lists.
- **Sync from Traffic:** extracts real observed hosts, services, and API endpoints directly from LARVA's MITM captures while filtering static files and third-party telemetry.
- **External ASM connector:** optional **ScopeSentry** integration.

### 4. MITM Traffic Workbench & Authenticated Browser MCP
- **Smart Traffic Triage (`Function → Traffic`):** automatic classification (`AUTH`, `ADMIN`, `GQL`, `UPLOAD`, `API`, `HTML`, `TELEMETRY`, `STATIC`), clickable host filter chips, noise toggle, Burp XML & HAR drag-and-drop import, live **MITM Rewrite Rules**, cURL copy, and 1-click **Inject to Task** (adds real observed HTTP exchanges directly to a task as `operator_input` facts).
- **Authenticated Browser MCP (`System → MCP`):** runs isolated headless Chromium via `playwright-mcp` routed through LARVA's MITM capture proxy, with a built-in **Browser Auth Session Manager** to import cookies from a logged-in Firefox session (paste `Cookie:` header, upload `.har`, or load `storageState.json` via `scripts/export_browser_session.py`).

### 5. Offensive Tooling, OOB & CVE Intelligence
- Ships inside Docker with **`nuclei`**, **`httpx`**, **`ffuf`**, **`nmap`**, **`sqlmap`**, **`subfinder`**, **`katana`**, **`dalfox`**, **`interactsh-client`**, and curated **SecLists / dirb** wordlists.
- **`scripts/cve_intel.py`**: live cross-referencing against **NVD API v2**, **FIRST EPSS**, **CISA KEV**, public GitHub PoCs, and local Nuclei templates.
- **26 built-in Skills** covering web/API security, OOB Interactsh, Strix-style hybrid source+live auditing, cloud/AD/network auditing, and CVE intelligence.

### 6. Reports, Alerts & Governance
- **One-click exports (`Function → Findings`):** **SARIF 2.1.0**, **Bug Bounty PoC Pack** (CVSS/CWE + synthesized `curl` PoC), **Executive HTML / Print-to-PDF**, JSON, and Markdown ZIP.
- **Native notifications (`System → Notify`):** **Slack**, **Discord**, Telegram, DingTalk, Feishu, WeCom, SMTP email, and custom webhooks.
- **Target Gate, Target Pins & Intercept:** visual management of **Target Gate Exemptions** (`System → Settings`), per-task **Target Pins** (`Task Detail → Overview`), and command interception rules with human-in-the-loop approval.

---

## Quick Start

```bash
git clone https://github.com/LARV-DEV/LARVA.git
cd LARVA
cp .env.example .env            # set POSTGRES_PASSWORD and LARVA_SECRET_KEY
docker compose up -d --build    # builds Next.js UI + Go binary and starts PostgreSQL
```

Open **http://127.0.0.1:8787** (bound strictly to loopback by default). On first launch, `/setup` asks for the one-time setup token printed in startup logs:

```bash
docker compose logs larva | grep "Setup token"
```

---

## Lab Controlled Egress & Stealth OpSec

For isolated purple-team labs where an agent needs internet research access **without** exfiltration risk:

### Controlled Research Egress Proxy (`scripts/research_egress_proxy.py`)
Pure Python 3 (`asyncio`, zero dependencies) HTTP/HTTPS proxy that enforces:
- **Destination port allowlist:** TCP `80` and `443` only (`--allow-ports 80,443`)
- **Strict upload caps:** `64 KB` per connection (`--max-conn-upload 65536`) and `1 MB` total per session (`--max-total-upload 1048576`)
- **Unlimited downloads:** read CVE advisories, PoCs, and docs without interruption
- **Client IP allowlist:** loopback only by default, or restricted exclusively to an attacker VM (`--allow-client`)
- **Live JSON telemetry:** `GET http://<bind>:<port>/_proxy/status`

```bash
python3 scripts/research_egress_proxy.py \
  --bind 10.10.0.1 --port 3128 \
  --allow-client 10.10.0.50 \
  --allow-ports 80,443 \
  --max-conn-upload 65536 \
  --max-total-upload 1048576
```

### Stealth OpSec Profile (`System → Settings → Target noise`)
Select **`Stealth (Silent OpSec)`** to cap target traffic to `0.5 req/s` (`2000 ms` delay, concurrency `1`) and instruct agents to minimize command count, avoid noisy sweeps, avoid touching logs/SIEM/monitors, and keep disk artifacts clean.

---

## Automation, API Keys & CI/CD

Generate revocable Personal Access Tokens (`lrv_...`, SHA-256 hashed, optional expiry) in **System → Settings → API Keys** and pass them via `X-API-Key` or `Authorization: Bearer`:

- **Headless CI/CD gate:** `python3 scripts/larva_ci.py`
- **Continuous Recon Diff Alerter (Slack / Discord / cron):**
  ```bash
  export LARVA_URL="http://127.0.0.1:8787"
  export LARVA_TOKEN="lrv_..."
  python3 scripts/continuous_recon.py --once --slack-webhook "$SLACK_WEBHOOK"
  ```
- **Strix / SARIF validation bridge:** `python3 scripts/strix_bridge.py`
- **Firefox / HAR browser session export:** `python3 scripts/export_browser_session.py --firefox --domain target.com`

---

## Security Defaults

- Bound exclusively to **`127.0.0.1:8787`** (UI/API) and **`127.0.0.1:8788`** (MITM proxy); PostgreSQL runs on an internal Docker network only.
- Hardened CORS (localhost/extension allowlist + `LARVA_CORS_ORIGINS`), security response headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`), `no-new-privileges`, and child-process secret scrubbing (`ScrubSecretEnv`).
- API keys, LLM credentials, and captured traffic secrets encrypted at rest with `0600` file permissions.

---

## License

Licensed under **GNU AGPL-3.0** — see [LICENSE](LICENSE). Built upon open-source AGPL-3.0 foundations and actively extended by **LARV-DEV**.
