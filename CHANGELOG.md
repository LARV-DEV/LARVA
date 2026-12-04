# Changelog

All notable changes to **LARVA** are documented in this file.

## [1.0.0] — LARVA Platform Release

### Multi-Agent Engine & Intelligence
- Code-owned **Operational Doctrine** (`agent/doctrine.go`) instructing Planner, Workers, MainAgent, and Chat agents to check installed Skills & specialized CLI/MCP tools first, proactively research discovered software/CVEs on the internet, and maintain clean OpSec hygiene.
- Built-in **Internet Search (`ddgs`)** enabled across autonomous roles alongside **`scripts/cve_intel.py`** (NVD API v2 + FIRST EPSS + CISA KEV + GitHub PoCs + local Nuclei template cross-referencing).
- Added **`oob-interactsh`** and **`strix-hybrid-audit`** skills plus curated SecLists/dirb wordlists and `interactsh-client` in Docker.

### Resilient LLM Pool & Provider Experience
- Enabled process-wide **LLM Failover Pool** by default with circuit-breaker recovery, earliest-cooldown probing, and protection against tripping the last healthy profile on transient `429` bursts.
- Added jittered exponential rate-limit backoff (`2s → 4s → 8s → 16s`) for `429 Too Many Requests`.
- Added automatic client-side RPM pacing (`1 req/s · 30 req/min`) for NVIDIA NIM profiles, plus `+ Model` key cloning and quick-pick chips in **System → LLM**.

### Asset Sync & Traffic Workbench
- Rebuilt **Function → Asset sync** into a 4-tab workbench:
  - **Passive Recon:** zero-key `crt.sh` + `subfinder` + `httpx` live probing.
  - **Import Scans & OpenAPI:** auto-detecting Nmap XML (`-oX`), OpenAPI/Swagger JSON, httpx/katana/subfinder JSONL, and plain target lists.
  - **Sync from Traffic:** extracts real hosts, services, and API endpoints from MITM proxy captures with static/telemetry noise filtering.
  - **ScopeSentry:** optional external ASM connector.
- Upgraded **Function → Traffic** with category classification (`AUTH`, `ADMIN`, `GQL`, `UPLOAD`, `API`, `TELEMETRY`, `STATIC`), host filter chips, noise hiding, Burp XML / HAR drag-and-drop import, live MITM Rewrite Rules manager, cURL copy, and 1-click **Inject to Task** (`POST /api/traffic/inject-fact`).
- Upgraded **Function → Findings** with interactive 2×4 KPI filter cards and **SARIF 2.1.0**, **Bug Bounty PoC Pack**, and **Executive HTML / Print-to-PDF** exporters.
- Added 1-click status filter chips to **Tasks** and company filter chips across all **Assets** tabs.

### Browser MCP, Lab OpSec & Security Hardening
- Hardened **Playwright Browser MCP** (`--headless --isolated --no-sandbox --ignore-https-errors` routed through MITM `:8788`) with a visual **Authenticated Browser Session Manager** (`GET/POST/DELETE /api/mcp/browser-session`) in **System → MCP** supporting Firefox `Cookie:` headers, HAR exports, and Playwright `storageState.json`.
- Added **`stealth` (Silent OpSec)** noise profile (`0.5 req/s`, concurrency `1`, low-noise agent guidance) and **`scripts/research_egress_proxy.py`** (controlled lab proxy: ports 80/443 only, 64 KB/conn & 1 MB total upload caps, unlimited downloads).
- Added **Revocable API Keys (`lrv_...`)** in **System → Settings**, native **Slack & Discord** notification channels, **Target Gate Exemptions** UI, **Task Target Pins** UI, and **`scripts/continuous_recon.py`**.
- Fixed false positives in built-in Intercept rules (allowing benign `/tmp` cleanup and Markdown report writes while keeping destructive system/HTTP protections strict).
- Hardened CORS (loopback/extension allowlist), added browser security headers, enabled `no-new-privileges`, and fixed `ScrubSecretEnv` for `LARVA_*` secrets.
