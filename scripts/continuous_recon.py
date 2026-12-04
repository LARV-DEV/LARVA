#!/usr/bin/env python3
"""
LARVA Continuous Recon & Diff Alerter
=====================================
Polls LARVA for newly discovered assets (subdomains, IPs, services, endpoints)
and findings, diffs them against the previous snapshot, and sends alerts to
Slack / Discord / custom webhook ONLY when new items appear.

Authenticates cleanly with a revocable LARVA API Key (System -> Settings -> API Keys):
  export LARVA_URL="http://127.0.0.1:8787"
  export LARVA_TOKEN="lrv_..."

Usage examples:
  # Single pass (for cron / systemd timer):
  python3 scripts/continuous_recon.py --once --slack-webhook "$SLACK_WEBHOOK"

  # Continuous daemon polling every 30 minutes with Discord alerts:
  python3 scripts/continuous_recon.py --interval 1800 --discord-webhook "$DISCORD_WEBHOOK"

  # Dry-run diff without modifying state:
  python3 scripts/continuous_recon.py --once --dry-run
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


ASSET_TYPES = ("root_domain", "subdomain", "ip", "service", "endpoint")


def api_request(base_url: str, token: str, path: str, method: str = "GET", body: Any = None) -> Any:
    url = base_url.rstrip("/") + path
    headers = {"Accept": "application/json"}
    if token:
        headers["X-API-Key"] = token
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}


def fetch_snapshot(base_url: str, token: str, company_id: int | None = None) -> dict[str, Any]:
    assets: dict[str, dict[str, Any]] = {}
    for typ in ASSET_TYPES:
        params: dict[str, Any] = {"type": typ, "limit": 500, "offset": 0}
        if company_id:
            params["q"] = f"company_id == {company_id}"
        try:
            res = api_request(base_url, token, "/api/assets?" + urllib.parse.urlencode(params))
        except Exception as exc:
            print(f"[warn] fetch assets type={typ}: {exc}", file=sys.stderr)
            continue
        rows = res.get("assets") or res.get("items") or (res if isinstance(res, list) else [])
        for a in rows:
            aid = str(a.get("id", ""))
            if not aid:
                continue
            val = a.get("value") or a.get("domain") or a.get("url") or a.get("ip") or f"asset#{aid}"
            assets[f"{typ}:{aid}"] = {"id": aid, "type": typ, "value": val}

    findings: dict[str, dict[str, Any]] = {}
    try:
        res = api_request(base_url, token, "/api/exploration/findings?limit=500")
        rows = res.get("findings") or res.get("items") or (res if isinstance(res, list) else [])
        for f in rows:
            fid = str(f.get("id", ""))
            if not fid:
                continue
            findings[fid] = {
                "id": fid,
                "severity": str(f.get("severity") or "info").lower(),
                "title": str(f.get("title") or f.get("name") or f"finding#{fid}"),
                "target": str(f.get("target") or f.get("url") or ""),
            }
    except Exception as exc:
        print(f"[warn] fetch findings: {exc}", file=sys.stderr)

    return {"assets": assets, "findings": findings, "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def compute_diff(prev: dict[str, Any], curr: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    prev_assets = prev.get("assets") or {}
    prev_findings = prev.get("findings") or {}
    new_assets = [v for k, v in (curr.get("assets") or {}).items() if k not in prev_assets]
    new_findings = [v for k, v in (curr.get("findings") or {}).items() if k not in prev_findings]
    return {"new_assets": new_assets, "new_findings": new_findings}


def format_alert_text(diff: dict[str, list[dict[str, Any]]]) -> str:
    lines = ["*LARVA Continuous Recon Diff*"]
    nf = diff["new_findings"]
    na = diff["new_assets"]
    if nf:
        lines.append(f"\nNew Findings ({len(nf)}):")
        for f in nf[:15]:
            sev = f["severity"].upper()
            tgt = f" — `{f['target']}`" if f.get("target") else ""
            lines.append(f"- [{sev}] {f['title']}{tgt}")
        if len(nf) > 15:
            lines.append(f"- … +{len(nf) - 15} more findings")
    if na:
        lines.append(f"\nNew Assets ({len(na)}):")
        for a in na[:20]:
            lines.append(f"- `{a['type']}` {a['value']}")
        if len(na) > 20:
            lines.append(f"- … +{len(na) - 20} more assets")
    return "\n".join(lines)


def post_webhook(url: str, payload: dict[str, Any]) -> None:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "LARVA-Continuous-Recon/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        resp.read()


def notify(args: argparse.Namespace, diff: dict[str, list[dict[str, Any]]]) -> None:
    text = format_alert_text(diff)
    if args.slack_webhook:
        post_webhook(args.slack_webhook, {"text": text})
    if args.discord_webhook:
        post_webhook(args.discord_webhook, {"content": text[:1950]})
    if args.webhook:
        post_webhook(args.webhook, {"source": "larva-continuous-recon", "diff": diff, "text": text})


def load_state(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def save_state(path: Path, snap: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(snap, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def run_once(args: argparse.Namespace) -> int:
    state_path = Path(args.state)
    prev = load_state(state_path)
    curr = fetch_snapshot(args.url, args.token, args.company_id)

    if prev is None:
        print(
            f"[baseline] captured {len(curr['assets'])} assets and {len(curr['findings'])} findings -> {state_path}"
        )
        if not args.dry_run:
            save_state(state_path, curr)
        return 0

    diff = compute_diff(prev, curr)
    total_new = len(diff["new_assets"]) + len(diff["new_findings"])
    if total_new == 0:
        print(f"[ok] no new assets or findings ({len(curr['assets'])} assets, {len(curr['findings'])} findings)")
    else:
        print(format_alert_text(diff))
        if not args.dry_run:
            notify(args, diff)

    if not args.dry_run:
        save_state(state_path, curr)
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="LARVA Continuous Recon & Diff Alerter")
    p.add_argument("--url", default=os.environ.get("LARVA_URL", "http://127.0.0.1:8787"))
    p.add_argument("--token", default=os.environ.get("LARVA_TOKEN", ""), help="Revocable LARVA API key (lrv_...)")
    p.add_argument("--company-id", type=int, default=None, help="Optional company ID filter")
    p.add_argument("--state", default="data/recon_diff_state.json", help="Baseline snapshot path")
    p.add_argument("--slack-webhook", default=os.environ.get("LARVA_SLACK_WEBHOOK", ""))
    p.add_argument("--discord-webhook", default=os.environ.get("LARVA_DISCORD_WEBHOOK", ""))
    p.add_argument("--webhook", default="", help="Generic JSON webhook URL")
    p.add_argument("--once", action="store_true", help="Run one diff check and exit (ideal for cron)")
    p.add_argument("--interval", type=int, default=1800, help="Seconds between polls when not using --once")
    p.add_argument("--dry-run", action="store_true", help="Print diffs without saving state or sending alerts")
    return p.parse_args(argv)


def main() -> None:
    args = parse_args()
    if args.once:
        sys.exit(run_once(args))
    while True:
        try:
            run_once(args)
        except Exception as exc:
            print(f"[error] recon pass failed: {exc}", file=sys.stderr)
        time.sleep(max(30, args.interval))


if __name__ == "__main__":
    main()
