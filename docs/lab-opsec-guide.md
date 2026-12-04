# Lab Controlled Egress & Stealth OpSec Guide

This guide covers configuring **LARVA** for controlled security laboratory and purple-team simulations where agents require external vulnerability research while maintaining strict anti-exfiltration boundaries and minimal defensive footprint.

---

## 1. Controlled Research Egress Proxy

`scripts/research_egress_proxy.py` is a zero-dependency Python 3 `asyncio` HTTP/HTTPS (`CONNECT`) proxy designed for lab gateways or local research isolation:

- **Port restriction:** allows only TCP `80` and `443` by default (`--allow-ports 80,443`). All other destination ports return `403 Forbidden`.
- **Upload byte caps (anti-exfiltration):**
  - Per-connection cap: `64 KB` (`--max-conn-upload 65536`)
  - Total session cap: `1 MB` (`--max-total-upload 1048576`)
- **Unlimited downloads:** allows unrestricted inbound responses so agents can read CVE advisories, NVD/EPSS feeds, GitHub PoCs, and documentation.
- **Client IP allowlist:** loopback only (`127.0.0.1`) by default, or restricted exclusively to an authorized lab VM via `--allow-client`.

### Example: Lab Gateway Deployment

```bash
python3 scripts/research_egress_proxy.py \
  --bind 10.10.0.1 \
  --port 3128 \
  --allow-client 10.10.0.50 \
  --allow-ports 80,443 \
  --max-conn-upload 65536 \
  --max-total-upload 1048576
```

### Live Telemetry

Query live counters and recent allow/deny events at any time:

```bash
curl -s http://127.0.0.1:8789/_proxy/status | jq .
```

To route LARVA's `web_search` tool through the proxy, set **Web Search Proxy** in **System → Settings** to `http://host.docker.internal:8789` (or your lab gateway address).

---

## 2. Stealth (Silent OpSec) Profile

In **System → Settings → Target noise**, select **`Stealth (Silent OpSec)`** (or set `LARVA_NOISE_PROFILE=stealth`):

- Caps target requests to **`0.5 req/s` per host** (`2000 ms` minimum spacing), burst `1`, max `1` in-flight per host (`2` global), with response caching (`120 s`).
- Enforces `nmap -T1 --max-rate 1 --max-retries 1` and single-worker pacing across CLI scanners.
- Appends strict **Low-Noise OpSec** rules to agent system prompts:
  - Combine targeted checks instead of running broad brute-force sweeps;
  - Never stop, modify, or tamper with SIEM/EDR agents, audit daemons, logs, or file timestamps;
  - Minimize temporary artifacts on disk and clean up scratch files inside the intent run directory.

---

## 3. Authenticated Browser MCP Sessions

To let LARVA's isolated Playwright Chromium explore authenticated SPA routes without exposing master credentials to prompts:

1. Open **System → MCP → Authenticated Browser Session → Import Session**, and either:
   - Paste a `Cookie:` request header from Firefox/Chrome DevTools,
   - Upload a `.har` network export, or
   - Export cookies from Firefox directly via CLI:
     ```bash
     python3 scripts/export_browser_session.py --firefox --domain app.example.com
     ```
2. LARVA writes `data/browser-auth.json` (`0600`) and automatically attaches `--storage-state` and the `:8788` MITM capture proxy to `playwright-mcp`.
3. In **Function → Traffic**, click any captured authenticated request and select **Inject to Task** to attach it directly to a task's exploration graph as a confirmed `operator_input` fact.
