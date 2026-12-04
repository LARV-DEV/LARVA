---
name: nuclei-poc-auditing
description: "Invoke this skill to perform targeted vulnerability verification using Nuclei templates, author custom declarative PoCs in YAML, and record structured findings under authorized scopes."
---

# nuclei-poc-auditing: Declarative Vulnerability Verification with Nuclei

This skill guides the agent in utilizing the installed Nuclei engine (`/usr/local/bin/nuclei`, v3.11.1) and the comprehensive `nuclei-templates` repository (`/root/nuclei-templates`, 14,000+ templates) to perform safe, reproducible vulnerability verification.

## Operational Boundaries & Hard Gates

1. **Authorized Scope Discipline**:
   - Only target URLs, domains, and IPs explicitly authorized in the task scope (`-target` or `-list`).
   - Exclude out-of-scope subdomains and endpoints using `-exclude-targets` or `-exclude-tags`.
2. **Rate Limiting & Server Respect**:
   - Always enforce rate limiting to prevent service degradation:
     ```bash
     nuclei -u https://target.com -rate-limit 15 -bulk-size 10 -concurrency 5
     ```
3. **Safe & Non-Destructive Scanning**:
   - Exclude known disruptive or intrusive templates during general auditing:
     ```bash
     nuclei -u https://target.com -exclude-tags intrusive,dos
     ```
4. **Traffic Recording**:
   - Route traffic through LARVA's recording proxy (`http://127.0.0.1:8788`) so that all vulnerability verification traffic is captured and indexed:
     ```bash
     nuclei -u https://target.com -proxy http://127.0.0.1:8788
     ```

---

## Targeted Scanning Workflows

### 1. Technology-Specific CVE Auditing
When an asset's technology stack is identified (e.g. Apache, Nginx, WordPress, Spring, Jenkins), run CVE checks specific to that stack:
```bash
# Example: Audit Apache or Nginx specific CVEs
nuclei -u https://target.com \
       -tags cve,tech \
       -severity medium,high,critical \
       -rate-limit 15 \
       -jsonl -o nuclei_findings.jsonl
```

### 2. High-Impact Bug Bounty Hunting (Exposures & Misconfigurations)
Search for exposed panels, leaked credentials, and configuration files:
```bash
nuclei -u https://target.com \
       -tags exposure,misconfig,panel,unauth \
       -exclude-tags intrusive \
       -rate-limit 20 \
       -jsonl -o exposures.jsonl
```

### 3. Single CVE / Specific PoC Verification
When verifying a specific CVE (e.g., CVE-2024-XXXX):
```bash
nuclei -u https://target.com \
       -id cve-2024-xxxx \
       -jsonl -o specific_cve.jsonl
```

---

## Authoring Custom Nuclei YAML Templates

When an agent identifies a unique application logic flaw or parameter vulnerability, it should generate a custom Nuclei template for reproducible proof-of-concept:

```yaml
id: custom-app-auth-bypass-poc

info:
  name: Custom Application - Authentication Bypass via Header Injection
  author: LARVA Autonomous Agent
  severity: high
  description: Verifies if the administrative profile endpoint improperly trusts the X-Forwarded-User header.
  tags: auth,bypass,custom

http:
  - method: GET
    path:
      - "{{BaseURL}}/api/v1/user/profile"
      - "{{BaseURL}}/admin/dashboard"

    headers:
      X-Forwarded-User: "admin"
      X-Custom-Role: "administrator"

    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200

      - type: word
        words:
          - "role\":\"administrator\""
          - "Welcome Admin"
        condition: or

      - type: word
        words:
          - "login"
          - "unauthorized"
        negative: true
```

---

## Findings Ingestion into LARVA

When Nuclei discovers a match (`nuclei_findings.jsonl`):
1. Parse the matched JSON object (contains `template-id`, `name`, `severity`, `matched-at`, `curl-command`, `extracted-results`).
2. Record the finding in LARVA's findings table with:
   - **Title**: `[Nuclei] <Template Name>`
   - **Severity**: Extracted from template metadata (`critical`, `high`, `medium`, `low`).
   - **Evidence**: Extracted response snippet and exact curl command.
   - **CVSS Score**: Sourced from the template `info.classification.cvss-score`.
