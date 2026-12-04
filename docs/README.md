# LARVA Documentation

Technical guides for operating, extending, and securing **LARVA**:

- **[Lab Controlled Egress & Stealth OpSec](lab-opsec-guide.md)** — Running isolated purple-team / lab assessments with strict upload caps (`64 KB/conn`, `1 MB total`), port `80/443` filtering, `stealth` low-noise profiles, and authenticated Firefox/HAR Browser MCP sessions.
- **[MITM Traffic Rewrite Rules](traffic-rewrite-rules.md)** — Modifying outbound headers, cookies, query strings, and bodies in real time via LARVA's capture proxy.
- **[Vulnerability Traffic Evidence](vulnerability-traffic-evidence.md)** — Binding confirmed findings and operator-injected facts (`POST /api/traffic/inject-fact`) to exact HTTP exchanges.
- **[Outcome Scorecard & Operational Lessons](rsi-lessons.md)** — How LARVA scores completed tasks and extracts reusable operational lessons.
- **[CLI & Automation Scripts](../scripts/README.md)** — Headless CI/CD (`larva_ci.py`), continuous recon diff alerting (`continuous_recon.py`), CVE intelligence (`cve_intel.py`), Strix/SARIF bridge (`strix_bridge.py`), and Burp ingestion (`burp_ingest.py`).
