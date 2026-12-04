#!/usr/bin/env python3
"""
CVE Intelligence & Exploitability Resolver for LARVA.
Combines:
  - NVD API v2 (CVSS v3.1/v4.0 score, vector, CWE, description)
  - FIRST EPSS API (exploit probability & percentile)
  - CISA KEV catalog (Known Exploited Vulnerabilities flag & due date)
  - trickest/cve (public GitHub PoCs & references)
  - Local Nuclei templates cross-reference
"""

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TRICKEST_RAW_BASE = "https://raw.githubusercontent.com/trickest/cve/main"
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API_BASE = "https://api.first.org/data/v1/epss"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NUCLEI_TEMPLATES_DIR = os.environ.get("NUCLEI_TEMPLATES_DIR", "/root/nuclei-templates")
KEV_CACHE_PATH = os.environ.get("LARVA_KEV_CACHE", "/tmp/larva_cisa_kev.json")
KEV_CACHE_TTL_SEC = 12 * 3600
USER_AGENT = "LARVA-Autonomous-Agent/2.0"


def http_get_json(url: str, timeout: int = 10, headers: dict | None = None) -> dict | None:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return None


def fetch_nvd(cve_id: str) -> dict:
    headers = {}
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key
    data = http_get_json(f"{NVD_API_BASE}?cveId={urllib.parse.quote(cve_id)}", timeout=12, headers=headers)
    if not data or not data.get("vulnerabilities"):
        return {}
    vuln = data["vulnerabilities"][0].get("cve", {})
    out = {}
    for d in vuln.get("descriptions", []):
        if d.get("lang") == "en":
            out["description"] = d.get("value", "")
            break

    metrics = vuln.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key) or []
        if entries:
            cd = entries[0].get("cvssData", {})
            out["cvss_version"] = cd.get("version")
            out["cvss_score"] = cd.get("baseScore")
            out["cvss_severity"] = cd.get("baseSeverity")
            out["cvss_vector"] = cd.get("vectorString")
            break

    cwes = []
    for w in vuln.get("weaknesses", []):
        for d in w.get("description", []):
            val = d.get("value", "")
            if val.startswith("CWE-"):
                cwes.append(val)
    if cwes:
        out["cwe"] = list(dict.fromkeys(cwes))

    refs = [r.get("url") for r in vuln.get("references", []) if r.get("url")]
    if refs:
        out["references"] = refs
    return out


def fetch_epss(cve_id: str) -> dict:
    data = http_get_json(f"{EPSS_API_BASE}?cve={urllib.parse.quote(cve_id)}", timeout=8)
    if not data or not data.get("data"):
        return {}
    row = data["data"][0]
    try:
        return {
            "epss": round(float(row["epss"]), 5),
            "epss_percentile": round(float(row["percentile"]), 4),
        }
    except Exception:
        return {}


def fetch_cisa_kev(cve_id: str) -> dict:
    catalog = None
    try:
        if os.path.isfile(KEV_CACHE_PATH) and (time.time() - os.path.getmtime(KEV_CACHE_PATH)) < KEV_CACHE_TTL_SEC:
            with open(KEV_CACHE_PATH, "r", encoding="utf-8") as fh:
                catalog = json.load(fh)
    except Exception:
        catalog = None

    if catalog is None:
        catalog = http_get_json(CISA_KEV_URL, timeout=12)
        if catalog:
            try:
                with open(KEV_CACHE_PATH, "w", encoding="utf-8") as fh:
                    json.dump(catalog, fh)
            except Exception:
                pass

    if not catalog:
        return {"in_kev": False}

    for item in catalog.get("vulnerabilities", []):
        if item.get("cveID", "").upper() == cve_id:
            return {
                "in_kev": True,
                "kev_date_added": item.get("dateAdded", ""),
                "kev_ransomware": item.get("knownRansomwareCampaignUse", ""),
                "kev_required_action": item.get("requiredAction", ""),
            }
    return {"in_kev": False}


def fetch_trickest(cve_id: str) -> dict:
    year = cve_id.split("-")[1]
    url = f"{TRICKEST_RAW_BASE}/{year}/{cve_id}.md"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            content = resp.read().decode("utf-8", errors="replace")
    except Exception:
        return {}
    return parse_cve_markdown(content)


def parse_cve_markdown(md: str) -> dict:
    products = [urllib.parse.unquote(p) for p in re.findall(r"label=Product&message=([^&\"]+)", md)]
    versions = [urllib.parse.unquote(v) for v in re.findall(r"label=Version&message=([^&\"]+)", md)]
    cwes = [urllib.parse.unquote(c) for c in re.findall(r"label=Vulnerability&message=([^&\"]+)", md)]

    desc_match = re.search(r"### Description\s*\n+([^#]+)", md)
    desc = desc_match.group(1).strip() if desc_match else ""

    references = []
    ref_match = re.search(r"#### Reference\s*\n+([^#]+)", md)
    if ref_match:
        for line in ref_match.group(1).strip().splitlines():
            line = line.strip().lstrip("-").strip()
            if line.startswith("http"):
                references.append(line)

    github_pocs = []
    gh_match = re.search(r"#### Github\s*\n+([^#]+)", md)
    if gh_match:
        for line in gh_match.group(1).strip().splitlines():
            line = line.strip().lstrip("-").strip()
            if line.startswith("http"):
                github_pocs.append(line)

    return {
        "products": list(dict.fromkeys(products)),
        "versions": list(dict.fromkeys(versions)),
        "cwe": list(dict.fromkeys(cwes)),
        "description": desc,
        "references": references,
        "github_pocs": github_pocs,
    }


def find_local_nuclei_templates(cve_id: str) -> list[str]:
    matches = []
    if not os.path.isdir(NUCLEI_TEMPLATES_DIR):
        return matches
    cve_lower = cve_id.lower()
    cve_pattern = cve_lower.replace("-", "_")
    for root, _, files in os.walk(NUCLEI_TEMPLATES_DIR):
        for f in files:
            if (f.endswith(".yaml") or f.endswith(".yml")) and (cve_lower in f.lower() or cve_pattern in f.lower()):
                matches.append(os.path.relpath(os.path.join(root, f), NUCLEI_TEMPLATES_DIR))
    return sorted(matches)


def fetch_cve(cve_id: str, offline: bool = False) -> dict:
    cve_id = cve_id.strip().upper()
    if not re.match(r"^CVE-(\d{4})-\d+$", cve_id):
        return {"error": f"Invalid CVE format: {cve_id}. Expected CVE-YYYY-NNNN"}

    nuclei_templates = find_local_nuclei_templates(cve_id)
    if offline:
        return {"cve": cve_id, "nuclei_templates": nuclei_templates}

    trickest = fetch_trickest(cve_id)
    nvd = fetch_nvd(cve_id)
    epss = fetch_epss(cve_id)
    kev = fetch_cisa_kev(cve_id)

    if not trickest and not nvd and not nuclei_templates:
        return {"error": f"{cve_id} not found in NVD, trickest/cve, or local nuclei-templates"}

    cwes = list(dict.fromkeys((nvd.get("cwe") or []) + (trickest.get("cwe") or [])))
    refs = list(dict.fromkeys((trickest.get("references") or []) + (nvd.get("references") or [])))

    return {
        "cve": cve_id,
        "cvss_version": nvd.get("cvss_version"),
        "cvss_score": nvd.get("cvss_score"),
        "cvss_severity": nvd.get("cvss_severity"),
        "cvss_vector": nvd.get("cvss_vector"),
        "epss": epss.get("epss"),
        "epss_percentile": epss.get("epss_percentile"),
        "in_kev": kev.get("in_kev", False),
        "kev_date_added": kev.get("kev_date_added", ""),
        "kev_ransomware": kev.get("kev_ransomware", ""),
        "products": trickest.get("products", []),
        "versions": trickest.get("versions", []),
        "cwe": cwes,
        "description": nvd.get("description") or trickest.get("description", ""),
        "references": refs,
        "github_pocs": trickest.get("github_pocs", []),
        "nuclei_templates": nuclei_templates,
    }


def main():
    parser = argparse.ArgumentParser(description="Query CVE intelligence (NVD, EPSS, CISA KEV, trickest/cve, Nuclei)")
    parser.add_argument("--cve", required=True, help="CVE identifier (e.g. CVE-2024-21413)")
    parser.add_argument("--json", action="store_true", help="Output raw JSON")
    parser.add_argument("--offline", action="store_true", help="Only search local nuclei templates")
    args = parser.parse_args()

    data = fetch_cve(args.cve, offline=args.offline)
    if args.json:
        print(json.dumps(data, indent=2))
        return

    if "error" in data:
        print(f"[-] {data['error']}", file=sys.stderr)
        sys.exit(1)

    print("\n=======================================================")
    print(f" CVE Intelligence: {data['cve']}")
    print("=======================================================")
    if data.get("cvss_score") is not None:
        print(f"CVSS v{data.get('cvss_version')}: {data['cvss_score']} ({data.get('cvss_severity')})  {data.get('cvss_vector', '')}")
    if data.get("epss") is not None:
        pct = round(data["epss_percentile"] * 100, 1)
        print(f"EPSS:      {data['epss']:.4f} (top {max(0.0, 100.0 - pct):.1f}% exploitation likelihood)")
    if data.get("in_kev"):
        print(f"CISA KEV:  YES (added {data.get('kev_date_added')}, ransomware={data.get('kev_ransomware')})")
    if data.get("products"):
        print(f"Products:  {', '.join(data['products'])}")
    if data.get("versions"):
        print(f"Versions:  {', '.join(data['versions'])}")
    if data.get("cwe"):
        print(f"CWE:       {', '.join(data['cwe'])}")
    if data.get("description"):
        print(f"\nDescription:\n{data['description']}\n")

    if data.get("nuclei_templates"):
        print(f"[+] Matching Local Nuclei Templates ({len(data['nuclei_templates'])}):")
        for t in data["nuclei_templates"]:
            print(f"    - {t}")
        print()

    if data.get("references"):
        print(f"[+] Technical References ({len(data['references'])}):")
        for r in data["references"][:6]:
            print(f"    - {r}")
        print()

    if data.get("github_pocs"):
        print(f"[+] Public GitHub PoCs & Analyses ({len(data['github_pocs'])}):")
        for g in data["github_pocs"][:8]:
            print(f"    - {g}")
        print()


if __name__ == "__main__":
    main()
