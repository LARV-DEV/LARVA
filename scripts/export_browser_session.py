#!/usr/bin/env python3
"""
LARVA Browser MCP Authenticated Session Importer
================================================
Exports cookies from your logged-in Firefox profile, a browser HAR file, or a
raw Cookie header into `data/browser-auth.json` (Playwright storageState format).

When `data/browser-auth.json` exists, LARVA automatically attaches
`--storage-state /app/data/browser-auth.json` to Playwright Browser MCP so every
autonomous worker starts already authenticated (cookies + session intact).

Examples:
  # 1) Export logged-in cookies for target domain(s) directly from Firefox:
  python3 scripts/export_browser_session.py --firefox --domain example.com --domain api.example.com

  # 2) Export from a Firefox cookies.sqlite file explicitly:
  python3 scripts/export_browser_session.py --firefox-db ~/.mozilla/firefox/xxxx.default-release/cookies.sqlite --domain example.com

  # 3) Export from a raw Cookie header:
  python3 scripts/export_browser_session.py --url https://app.example.com --cookie "session=abc123; csrftoken=xyz"

  # 4) Export from a browser HAR capture:
  python3 scripts/export_browser_session.py --har capture.har --domain example.com
"""

import argparse
import glob
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from urllib.parse import urlparse


def find_firefox_cookie_dbs() -> list[str]:
    patterns = [
        os.path.expanduser("~/.mozilla/firefox/*/cookies.sqlite"),
        os.path.expanduser("~/snap/firefox/common/.mozilla/firefox/*/cookies.sqlite"),
        os.path.expanduser("~/.var/app/org.mozilla.firefox/.mozilla/firefox/*/cookies.sqlite"),
    ]
    found = []
    for pat in patterns:
        found.extend(glob.glob(pat))
    found.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    return found


def domain_matches(cookie_host: str, filters: list[str]) -> bool:
    if not filters:
        return True
    ch = cookie_host.lstrip(".").lower()
    for f in filters:
        fl = f.lstrip(".").lower()
        if ch == fl or ch.endswith("." + fl):
            return True
    return False


def same_site_from_ff(val) -> str:
    # Firefox moz_cookies.sameSite: 0=None, 1=Lax, 2=Strict
    if val == 2:
        return "Strict"
    if val == 1:
        return "Lax"
    return "None"


def read_firefox_cookies(db_path: str, domains: list[str]) -> list[dict]:
    # Copy to temp file because Firefox locks cookies.sqlite while open.
    tmp_dir = tempfile.mkdtemp(prefix="larva_ff_")
    try:
        tmp_db = os.path.join(tmp_dir, "cookies.sqlite")
        shutil.copy2(db_path, tmp_db)
        for ext in ("-wal", "-shm"):
            if os.path.isfile(db_path + ext):
                shutil.copy2(db_path + ext, tmp_db + ext)
        conn = sqlite3.connect(tmp_db)
        cur = conn.cursor()
        cur.execute(
            "SELECT name, value, host, path, expiry, isSecure, isHttpOnly, sameSite FROM moz_cookies"
        )
        cookies = []
        for name, value, host, path, expiry, is_secure, is_httponly, same_site in cur.fetchall():
            if not name or not host:
                continue
            if not domain_matches(host, domains):
                continue
            ss = same_site_from_ff(same_site)
            secure = bool(is_secure)
            if ss == "None" and not secure:
                ss = "Lax"
            cookies.append({
                "name": str(name),
                "value": str(value),
                "domain": str(host),
                "path": str(path or "/"),
                "expires": int(expiry) if expiry and int(expiry) > 0 else -1,
                "httpOnly": bool(is_httponly),
                "secure": secure,
                "sameSite": ss,
            })
        conn.close()
        return cookies
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def read_har_cookies(har_path: str, domains: list[str]) -> list[dict]:
    with open(har_path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    by_key = {}
    for entry in doc.get("log", {}).get("entries", []):
        req = entry.get("request", {})
        url = req.get("url", "")
        host = urlparse(url).hostname or ""
        if not host or not domain_matches(host, domains):
            continue
        for c in req.get("cookies", []):
            name = c.get("name")
            if not name:
                continue
            key = (host, name)
            by_key[key] = {
                "name": name,
                "value": c.get("value", ""),
                "domain": host,
                "path": c.get("path") or "/",
                "expires": -1,
                "httpOnly": bool(c.get("httpOnly", False)),
                "secure": url.startswith("https://"),
                "sameSite": "Lax",
            }
    return list(by_key.values())


def parse_cookie_header(url: str, cookie_header: str) -> list[dict]:
    parsed = urlparse(url)
    host = parsed.hostname
    if not host:
        raise ValueError(f"Invalid URL: {url}")
    cookies = []
    for part in cookie_header.split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        if not name:
            continue
        cookies.append({
            "name": name,
            "value": value.strip(),
            "domain": host,
            "path": "/",
            "expires": -1,
            "httpOnly": False,
            "secure": parsed.scheme == "https",
            "sameSite": "Lax",
        })
    return cookies


def main():
    parser = argparse.ArgumentParser(description="Export authenticated browser cookies to LARVA Browser MCP storageState")
    parser.add_argument("--firefox", action="store_true", help="Auto-detect most recently used Firefox profile cookies.sqlite")
    parser.add_argument("--firefox-db", default="", help="Explicit path to Firefox cookies.sqlite")
    parser.add_argument("--har", default="", help="Import cookies from a browser HAR file")
    parser.add_argument("--url", default="", help="Target URL (used with --cookie)")
    parser.add_argument("--cookie", default="", help="Raw Cookie header string (e.g. 'sid=abc; csrf=xyz')")
    parser.add_argument("--domain", action="append", default=[], help="Filter to target domain(s) (repeatable, e.g. --domain target.com)")
    parser.add_argument("--out", default="data/browser-auth.json", help="Output storageState path (default: data/browser-auth.json)")
    args = parser.parse_args()

    cookies: list[dict] = []
    if args.firefox or args.firefox_db:
        db_path = args.firefox_db
        if not db_path:
            dbs = find_firefox_cookie_dbs()
            if not dbs:
                print("[-] No Firefox cookies.sqlite found. Pass --firefox-db <path>.", file=sys.stderr)
                sys.exit(1)
            db_path = dbs[0]
        print(f"[*] Reading Firefox cookies from {db_path}")
        cookies.extend(read_firefox_cookies(db_path, args.domain))
    if args.har:
        print(f"[*] Reading HAR cookies from {args.har}")
        cookies.extend(read_har_cookies(args.har, args.domain))
    if args.cookie:
        if not args.url:
            parser.error("--cookie requires --url")
        cookies.extend(parse_cookie_header(args.url, args.cookie))

    if not cookies:
        print("[-] No matching cookies found. Check --domain filter or input source.", file=sys.stderr)
        sys.exit(1)

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    state = {"cookies": cookies, "origins": []}
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2)
    os.chmod(args.out, 0o600)

    hosts = sorted({c["domain"].lstrip(".") for c in cookies})
    print(f"[+] Exported {len(cookies)} cookie(s) across {len(hosts)} domain(s) -> {args.out}")
    print(f"    Domains: {', '.join(hosts[:10])}{'...' if len(hosts) > 10 else ''}")
    print("[*] Restart LARVA (`docker compose restart larva`) to attach --storage-state to Browser MCP automatically.")


if __name__ == "__main__":
    main()
