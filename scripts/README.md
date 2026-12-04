# LARVA Scripts & Automation CLI

All standalone Python utilities in `scripts/` use the Python 3 standard library only (zero external `pip` dependencies required) and support authentication via revocable LARVA Personal Access Tokens (`LARVA_TOKEN=lrv_...` generated in **System → Settings → API Keys**).

| Script | Purpose |
| :--- | :--- |
| `larva_ci.py` | Headless CI/CD runner — launches a LARVA assessment, streams progress, enforces severity gates, and exports SARIF / JSON / Markdown reports. |
| `continuous_recon.py` | Polls LARVA assets & findings, diffs against `data/recon_diff_state.json`, and sends **Slack / Discord / Webhook** alerts only when new attack surface or findings appear. |
| `research_egress_proxy.py` | Controlled HTTP/HTTPS (`CONNECT`) research proxy for lab gateways: TCP `80/443` allowlist, `64 KB/conn` & `1 MB` total upload caps, unlimited downloads, and `/_proxy/status` JSON telemetry. |
| `cve_intel.py` | Multi-source CVE intelligence CLI querying **NVD API v2**, **FIRST EPSS**, **CISA KEV**, GitHub PoCs, and local Nuclei templates. |
| `export_browser_session.py` | Exports authenticated cookies from Firefox (`cookies.sqlite`), HAR files, or raw `Cookie:` headers into `data/browser-auth.json` (`0600`) for Playwright Browser MCP. |
| `strix_bridge.py` | Imports external SARIF / Strix static-analysis findings into LARVA tasks for live dynamic verification and PoC generation. |
| `burp_ingest.py` | Pushes Burp Suite XML exports into LARVA's `/api/traffic/ingest` endpoint. |
| `posture_check.py` | Runs automated security posture checks against a local LARVA deployment. |
| `backup.sh` | Creates timestamped PostgreSQL dumps and encrypted `data/` archives under `backups/`. |
