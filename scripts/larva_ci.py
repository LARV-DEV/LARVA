#!/usr/bin/env python3
"""
LARVA Headless CI/CD Scanner CLI (Strix-inspired non-interactive mode).
=======================================================================
Launches an autonomous LARVA task from CI/CD (GitHub Actions, GitLab CI,
or local terminal), monitors execution until completion or timeout, exports
SARIF 2.1.0 and/or Bug Bounty Markdown reports, and exits non-zero when
findings meet or exceed the configured severity threshold.

Examples:
  python3 scripts/larva_ci.py \
    --url http://127.0.0.1:8787 \
    --password "$LARVA_PASSWORD" \
    --goal "Audit https://staging.example.com for OWASP Top 10 and BOLA/IDOR" \
    --scope "staging.example.com" \
    --sarif larva-results.sarif.json \
    --bounty larva-report.md \
    --fail-on high \
    --timeout 1800
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
TERMINAL_STATUSES = {"done", "completed", "failed", "timeout", "stopped", "cancelled"}


class LarvaClient:
    def __init__(self, base_url: str, token: str):
        self.base_url = base_url.rstrip("/")
        self.token = token

    def _request(self, method: str, path: str, body: dict | None = None, raw: bool = False):
        url = f"{self.base_url}{path}"
        headers = {"Authorization": f"Bearer {self.token}"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=30) as resp:
            payload = resp.read()
            if raw:
                return payload
            return json.loads(payload.decode("utf-8"))

    @classmethod
    def login(cls, base_url: str, username: str, password: str) -> "LarvaClient":
        url = f"{base_url.rstrip('/')}/api/auth/login"
        payload = json.dumps({"username": username, "password": password}).encode("utf-8")
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            token = data.get("token")
            if not token:
                raise RuntimeError("Login succeeded but no JWT token was returned")
            return cls(base_url, token)

    def create_task(self, description: str, goal: str, scope: list[str]) -> str:
        payload: dict = {
            "description": description,
            "goal": goal,
        }
        if scope:
            payload["scope"] = [{"value": s.strip()} for s in scope if s.strip()]
        res = self._request("POST", "/api/tasks", payload)
        task_id = str(res.get("id") or res.get("task", {}).get("id") or "")
        if not task_id:
            raise RuntimeError(f"Unexpected create_task response: {res}")
        return task_id

    def get_task(self, task_id: str) -> dict:
        return self._request("GET", f"/api/tasks/{urllib.parse.quote(task_id)}")

    def list_findings(self, task_id: str) -> list[dict]:
        q = urllib.parse.urlencode({"task": task_id, "pageSize": 500})
        res = self._request("GET", f"/api/exploration/findings?{q}")
        if isinstance(res, list):
            return res
        return res.get("items") or res.get("findings") or []

    def export_findings(self, task_id: str, fmt: str) -> bytes:
        q = urllib.parse.urlencode({"scope": "filtered", "task": task_id, "format": fmt})
        return self._request("GET", f"/api/exploration/findings/export?{q}", raw=True)

    def stop_task(self, task_id: str):
        try:
            self._request("POST", f"/api/tasks/{urllib.parse.quote(task_id)}/control", {"action": "stop"})
        except Exception:
            pass


def main():
    parser = argparse.ArgumentParser(description="LARVA Headless CI/CD Pentest Runner")
    parser.add_argument("--url", default=os.environ.get("LARVA_URL", "http://127.0.0.1:8787"), help="LARVA server URL")
    parser.add_argument("--user", default=os.environ.get("LARVA_USER", "LARVA"), help="LARVA username")
    parser.add_argument("--password", default=os.environ.get("LARVA_PASSWORD", ""), help="LARVA password")
    parser.add_argument("--token", default=os.environ.get("LARVA_TOKEN", ""), help="JWT token (skips login)")
    parser.add_argument("--task-id", default="", help="Attach to an existing task ID instead of creating one")
    parser.add_argument("--description", default="CI/CD Autonomous Security Scan", help="Task title/description")
    parser.add_argument("--goal", default="", help="Pentest goal (required unless --task-id is given)")
    parser.add_argument("--scope", action="append", default=[], help="Target scope entry (repeatable)")
    parser.add_argument("--timeout", type=int, default=1800, help="Max wait time in seconds (default: 1800)")
    parser.add_argument("--poll-interval", type=int, default=15, help="Polling interval in seconds (default: 15)")
    parser.add_argument("--sarif", default="", help="Write SARIF 2.1.0 output to path")
    parser.add_argument("--bounty", default="", help="Write Bug Bounty Markdown report to path")
    parser.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="high",
                        help="Exit with code 2 if any finding meets/exceeds this severity (default: high)")
    parser.add_argument("--verified-only", action="store_true",
                        help="Only count findings with verification_status=verified or status=confirmed toward --fail-on")
    args = parser.parse_args()

    if not args.task_id and not args.goal.strip():
        parser.error("Provide --goal to start a new scan or --task-id to monitor an existing task.")

    try:
        if args.token:
            client = LarvaClient(args.url, args.token)
        else:
            if not args.password:
                print("[-] Set --token, --password, or LARVA_PASSWORD.", file=sys.stderr)
                sys.exit(1)
            client = LarvaClient.login(args.url, args.user, args.password)
    except Exception as e:
        print(f"[-] Authentication failed: {e}", file=sys.stderr)
        sys.exit(1)

    task_id = args.task_id
    if not task_id:
        try:
            task_id = client.create_task(args.description, args.goal, args.scope)
            print(f"[+] Started LARVA task #{task_id}: {args.description}")
        except Exception as e:
            print(f"[-] Failed to create task: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        print(f"[*] Monitoring existing LARVA task #{task_id}")

    deadline = time.time() + args.timeout
    last_status = None
    while True:
        try:
            task = client.get_task(task_id)
            status = str(task.get("status") or "").lower()
            if status != last_status:
                print(f"[*] Task #{task_id} status: {status}")
                last_status = status
            if status in TERMINAL_STATUSES:
                break
        except Exception as e:
            print(f"[!] Poll warning: {e}", file=sys.stderr)

        if time.time() >= deadline:
            print(f"[!] Timeout ({args.timeout}s) reached; stopping task #{task_id}...", file=sys.stderr)
            client.stop_task(task_id)
            break
        time.sleep(max(2, args.poll_interval))

    findings = client.list_findings(task_id)
    counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    breaching = []
    threshold = SEV_ORDER.get(args.fail_on, 99)

    for f in findings:
        sev = str(f.get("severity") or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1
        if args.fail_on != "none" and SEV_ORDER.get(sev, 0) >= threshold:
            status_val = str(f.get("status") or "").lower()
            ver_val = str(f.get("verification_status") or "").lower()
            if status_val in ("false_positive", "duplicate", "ignored"):
                continue
            if args.verified_only and status_val != "confirmed" and ver_val != "verified":
                continue
            breaching.append(f)

    print(
        f"[+] Task #{task_id} finished. Findings: total={len(findings)} "
        f"(critical={counts['critical']}, high={counts['high']}, medium={counts['medium']}, low={counts['low']})"
    )

    if args.sarif:
        sarif_bytes = client.export_findings(task_id, "sarif")
        with open(args.sarif, "wb") as fh:
            fh.write(sarif_bytes)
        print(f"[+] Wrote SARIF 2.1.0 report to {args.sarif}")

    if args.bounty:
        md_bytes = client.export_findings(task_id, "bounty")
        with open(args.bounty, "wb") as fh:
            fh.write(md_bytes)
        print(f"[+] Wrote Bug Bounty submission report to {args.bounty}")

    if breaching:
        print(f"[!] CI gate failed: {len(breaching)} finding(s) >= {args.fail_on}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
