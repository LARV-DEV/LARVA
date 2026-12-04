#!/usr/bin/env python3
"""
LARVA <-> Strix / SARIF Bridge
==============================
Bridges Strix (`usestrix/strix`) or any SARIF 2.1.0 scanner (Semgrep, CodeQL,
Trivy, Nuclei) into LARVA so LARVA's autonomous workers can dynamically verify
every candidate finding through the recording MITM proxy, generate PoE L3+
evidence, and chain exploits.

Usage:
  1) Ingest an existing Strix / SARIF report and spawn a LARVA validation task:
     python3 scripts/strix_bridge.py --sarif strix_runs/results.sarif.json \
       --target https://staging.example.com --password "$LARVA_PASSWORD"

  2) Run `strix` directly (if installed) and hand off its SARIF findings to LARVA:
     python3 scripts/strix_bridge.py --run-strix --strix-target ./my-app \
       --target https://staging.example.com --password "$LARVA_PASSWORD"
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request


def load_sarif_findings(path: str) -> list[dict]:
    with open(path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    out = []
    for run in doc.get("runs", []):
        tool_name = run.get("tool", {}).get("driver", {}).get("name", "SARIF")
        rules = {r.get("id"): r for r in run.get("tool", {}).get("driver", {}).get("rules", []) if r.get("id")}
        for res in run.get("results", []):
            rule_id = res.get("ruleId", "finding")
            rule = rules.get(rule_id, {})
            level = str(res.get("level") or rule.get("defaultConfiguration", {}).get("level") or "warning").lower()
            sev = "high" if level == "error" else ("medium" if level == "warning" else "low")
            msg = res.get("message", {}).get("text") or rule.get("shortDescription", {}).get("text") or rule_id
            locs = []
            for loc in res.get("locations", []):
                phys = loc.get("physicalLocation", {})
                uri = phys.get("artifactLocation", {}).get("uri", "")
                line = phys.get("region", {}).get("startLine")
                if uri:
                    locs.append(f"{uri}:{line}" if line else uri)
            out.append({
                "tool": tool_name,
                "rule_id": rule_id,
                "severity": sev,
                "message": " ".join(str(msg).split())[:300],
                "locations": locs[:3],
            })
    return out


def login(base_url: str, user: str, password: str) -> str:
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/auth/login",
        data=json.dumps({"username": user, "password": password}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        token = json.loads(resp.read().decode("utf-8")).get("token")
        if not token:
            raise RuntimeError("Login returned no token")
        return token


def create_validation_task(base_url: str, token: str, target: str, findings: list[dict], source_label: str) -> str:
    lines = [
        f"Validate and exploit-verify {len(findings)} candidate finding(s) imported from {source_label} against {target}.",
        "Use the strix-hybrid-audit and oob-interactsh skills: verify each candidate through LARVA's recording proxy,",
        "confirm PoE L3+, discard false positives with counterevidence, and attach minimal remediation diffs.",
        "",
        "Candidates:",
    ]
    for i, f in enumerate(findings[:25], 1):
        loc = f" @ {', '.join(f['locations'])}" if f["locations"] else ""
        lines.append(f"{i}. [{f['severity'].upper()}] ({f['rule_id']}) {f['message']}{loc}")
    if len(findings) > 25:
        lines.append(f"... and {len(findings) - 25} more candidate(s).")

    payload = {
        "description": f"{source_label} -> LARVA Validation ({target})",
        "goal": "\n".join(lines),
    }
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/tasks",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        res = json.loads(resp.read().decode("utf-8"))
        return str(res.get("id") or res.get("task", {}).get("id") or "")


def main():
    parser = argparse.ArgumentParser(description="Bridge Strix / SARIF findings into a LARVA validation task")
    parser.add_argument("--sarif", default="", help="Path to SARIF 2.1.0 file to import")
    parser.add_argument("--run-strix", action="store_true", help="Invoke local `strix` CLI first and capture SARIF")
    parser.add_argument("--strix-target", default="", help="Target path or URL passed to `strix --target`")
    parser.add_argument("--target", required=True, help="Live target URL/domain for LARVA dynamic verification")
    parser.add_argument("--url", default=os.environ.get("LARVA_URL", "http://127.0.0.1:8787"), help="LARVA URL")
    parser.add_argument("--user", default=os.environ.get("LARVA_USER", "LARVA"), help="LARVA username")
    parser.add_argument("--password", default=os.environ.get("LARVA_PASSWORD", ""), help="LARVA password")
    parser.add_argument("--token", default=os.environ.get("LARVA_TOKEN", ""), help="LARVA JWT token")
    parser.add_argument("--dry-run", action="store_true", help="Parse and print candidates without creating a LARVA task")
    args = parser.parse_args()

    sarif_path = args.sarif
    source_label = "SARIF"

    if args.run_strix:
        source_label = "Strix"
        strix_bin = shutil.which("strix")
        if not strix_bin:
            print("[-] `strix` CLI not found in PATH. Install via `pipx install strix-agent` or pass --sarif.", file=sys.stderr)
            sys.exit(1)
        if not args.strix_target:
            parser.error("--run-strix requires --strix-target")
        if not sarif_path:
            sarif_path = os.path.join(tempfile.gettempdir(), f"strix_{os.getpid()}.sarif.json")
        cmd = [strix_bin, "--target", args.strix_target, "--non-interactive", "--sarif", sarif_path]
        print(f"[*] Running Strix: {' '.join(cmd)}")
        rc = subprocess.call(cmd)
        if rc != 0 and not os.path.isfile(sarif_path):
            print(f"[-] Strix exited with code {rc} and produced no SARIF at {sarif_path}", file=sys.stderr)
            sys.exit(rc)

    if not sarif_path or not os.path.isfile(sarif_path):
        print(f"[-] SARIF file not found: {sarif_path}", file=sys.stderr)
        sys.exit(1)

    findings = load_sarif_findings(sarif_path)
    print(f"[+] Parsed {len(findings)} finding(s) from {sarif_path}")
    if not findings:
        return

    if args.dry_run:
        print(json.dumps(findings, indent=2))
        return

    token = args.token
    if not token:
        if not args.password:
            print("[-] Provide --token, --password, or LARVA_PASSWORD.", file=sys.stderr)
            sys.exit(1)
        token = login(args.url, args.user, args.password)

    task_id = create_validation_task(args.url, token, args.target, findings, source_label)
    print(f"[+] Created LARVA validation task #{task_id} -> {args.url.rstrip('/')}/function/tasks/detail?id={task_id}")


if __name__ == "__main__":
    main()
