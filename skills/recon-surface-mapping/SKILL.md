---
name: recon-surface-mapping
description: "Invoke this skill for attack surface discovery, OSINT, certificate transparency analysis, subdomain enumeration, cloud asset mapping, and public repository secret detection under authorized scopes."
---

# recon-surface-mapping: Attack Surface Discovery & OSINT

This skill guides the agent through systematic, authorized attack surface mapping and reconnaissance, leveraging workflows and tool methodologies referenced in RedTeam-Tools.

## Operational Boundaries & Hard Gates

1. **Explicit Scope Authorization**: Only discover and record assets belonging to the authorized domain, CIDR, or organization defined in the task scope.
2. **Passive First**: Prioritize passive OSINT (Certificate Transparency logs, DNS records, public search indexes) before performing active network requests.
3. **No Disruptive Probing**: Do not launch denial-of-service, destructive brute-force, or unthrottled port scans against live production targets.
4. **Secret Handling**: If leaked API keys, tokens, or credentials are found in public repositories, immediately record them as findings with redacted values (`AKIA...****`); never attempt to use stolen credentials against third-party unauthorized infrastructure.

---

## Methodology & Workflow

### Phase 1: Passive OSINT & Certificate Discovery
Gather domains, subdomains, and historical records without touching target infrastructure directly:
- **Certificate Transparency Logs**:
  Query `crt.sh` and public transparency logs for SAN (Subject Alternative Names) matching the target domain:
  ```bash
  curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u
  ```
- **DNS Records Enumeration**:
  Query authoritative nameservers, MX, TXT (SPF/DMARC), and CNAME records (`dnsrecon`, `dig`, or `nslookup`):
  ```bash
  dnsrecon -d target.com -t std --json dns_results.json
  ```
- **Email Security & Spoofing Posture**:
  Inspect SPF, DMARC, and DKIM configuration for missing or permissive records (`v=spf1 ... ~all` vs `-all`).

### Phase 2: Active Subdomain Discovery & HTTP Probing
- **Subdomain Enumeration**:
  Combine passive sources and active resolution:
  ```bash
  subfinder -d target.com -silent -o subdomains.txt
  ```
- **Live HTTP Service Probing**:
  Filter live web services, record status codes, page titles, and web technologies:
  ```bash
  cat subdomains.txt | httpx -silent -title -tech-detect -status-code -ip -json -o live_hosts.json
  ```
- **Subdomain Takeover Checking**:
  Detect unclaimed CNAME aliases (pointing to GitHub Pages, AWS S3, Heroku, Azure Traffic Manager, etc.):
  ```bash
  subzy run --targets subdomains.txt --hide_fails
  ```

### Phase 3: Cloud Bucket & Storage Exposure
Identify misconfigured or publicly readable cloud storage assets:
- **Storage Discovery**:
  Identify cloud bucket naming conventions based on organization permutations:
  ```bash
  # Check S3, GCP, and Azure storage endpoints for public read access
  cloudbrute -d target.com -k target_keywords.txt -m storage -o cloud_assets.json
  ```
- **Security Check**:
  Verify if buckets return `AccessDenied` (properly secured) or allow unauthenticated `ListBucket` / anonymous downloads.

### Phase 4: Public Secret & Leak Detection
Scan public code repositories and version control history for committed secrets:
- **Secret Scanning**:
  Use `trufflehog` or `githarvester` to scan targeted repositories, commit logs, and documentation:
  ```bash
  trufflehog git https://github.com/target-org/public-repo --json
  ```
- Look for high-risk keys: AWS (`AKIA`), Google Cloud API keys, Stripe secret keys, database connection strings, JWT signing secrets.

---

## Output & Evidence Structuring

Record all discoveries into LARVA's asset store and findings:
- Record verified active subdomains and IPs into the **Assets** table.
- Record any exposed secrets, subdomain takeovers, or misconfigured buckets as **Findings** with severity:
  - Unclaimed CNAME / Subdomain Takeover: **High / Critical**
  - Exposed Cloud Storage Bucket with sensitive data: **High / Critical**
  - Permissive SPF/DMARC configuration: **Low / Info**
  - Live HTTP endpoints discovered: Staged for next phase (Web & API security audit).
