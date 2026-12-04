---
name: content-discovery-fuzzing
description: "Invoke this skill for web directory enumeration, endpoint discovery, backup file detection, and parameter fuzzing using ffuf, feroxbuster, and gobuster methodologies."
---

# content-discovery-fuzzing: Web Content Discovery & Parameter Fuzzing

This skill guides the agent through systematic discovery of unlinked web paths, sensitive files, API routes, and hidden request parameters under authorized scopes.

## Operational Boundaries & Hard Gates

1. **Target Authorization**: Only fuzz hosts and domains explicitly listed in the task scope.
2. **Rate Limiting & Server Health**:
   - Always apply rate limiting (e.g. `-rate 20` or `-t 10`) to prevent overwhelming target services.
   - Monitor HTTP response latency; if consecutive `429 Too Many Requests` or `5xx Server Error` codes occur, back off immediately.
3. **Burp Suite Proxy Recording**:
   - When configured, proxy fuzzing requests or key hits through LARVA's recording proxy (`http://127.0.0.1:8788`) so traffic is indexed and available for IA review.
4. **Prohibited Targets**: Never fuzz destructive administrative actions, delete routes (`/api/v1/delete/*`), or mass registration/password reset forms.

---

## Methodology & Workflow

### Phase 1: Directory & Route Enumeration
Discover unlinked endpoints, administrative panels, and API base routes:
- **Fast Content Discovery (`ffuf` / `feroxbuster`)**:
  ```bash
  ffuf -u "https://target.com/FUZZ" \
       -w /usr/share/wordlists/dirb/common.txt \
       -mc 200,204,301,302,307,401,403 \
       -fc 404 \
       -rate 30 \
       -o discovery_results.json -of json
  ```
- **File Extensions & Backups**:
  Enumerate sensitive file extensions often left on production servers (`.bak`, `.old`, `.json`, `.env`, `.git`, `.sql`):
  ```bash
  ffuf -u "https://target.com/FUZZ" \
       -w /usr/share/wordlists/dirb/common.txt \
       -e .json,.bak,.env,.old,.txt,.php,.config \
       -mc 200,301,302 \
       -rate 25
  ```

### Phase 2: Recursive & API Route Fuzzing
- **Feroxbuster for Recursive Route Discovery**:
  ```bash
  feroxbuster -u "https://target.com" \
              -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
              --depth 2 \
              --threads 15 \
              --filter-status 404 \
              --proxy http://127.0.0.1:8788
  ```

### Phase 3: Hidden Parameter Mining (GET & POST)
Discover hidden debug parameters, admin flags, or redirection parameters:
- **Parameter Fuzzing with `ffuf`**:
  ```bash
  # GET parameter discovery
  ffuf -u "https://target.com/api/v1/profile?FUZZ=1" \
       -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
       -fs 1250  # Filter out baseline response length

  # POST JSON parameter discovery
  ffuf -u "https://target.com/api/v1/user" \
       -X POST \
       -H "Content-Type: application/json" \
       -d '{"FUZZ": "test"}' \
       -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
       -mc 200,400,500
  ```

### Phase 4: Burp Suite Traffic Ingestion
When valuable endpoints are discovered:
1. Re-issue requests through the LARVA MITM proxy (`http://127.0.0.1:8788`) or export from Burp Suite.
2. Ingest into LARVA using `/app/scripts/burp_ingest.py`:
   ```bash
   python3 /app/scripts/burp_ingest.py \
       --server http://127.0.0.1:8787 \
       --file burp_discovered_traffic.xml \
       --token "$LARVA_JWT_TOKEN"
   ```

---

## Output & Evidence Structuring

- Log discovered endpoints and parameters into the task activity notes.
- Flag high-risk findings:
  - Exposed `.env`, `.git/`, `.aws/credentials` or configuration files: **Critical**
  - Unauthenticated Admin / Internal Management endpoints: **High**
  - Disclosed API documentation (`swagger.json`, `openapi.yaml`): **Medium / Info**
