---
name: strix-hybrid-audit
description: "Invoke this skill for Strix-style hybrid whitebox + blackbox auditing: trace source code sinks to live endpoints, prove exploitability with real PoCs through LARVA's proxy, and generate minimal verified remediation patches."
---

# strix-hybrid-audit: Whitebox + Blackbox Validation & Auto-Patching

Inspired by Strix's exploit-first validation methodology, combine static source analysis (when repository/code is available in the workspace) with dynamic live verification so **zero theoretical false positives** reach the findings table, and every confirmed finding ships with a concrete remediation diff.

## 4-Phase Closed Loop

### Phase 1 — Code-to-Surface Threat Modeling (Whitebox)
When source code is present in the workspace:
1. Map externally reachable entrypoints (HTTP routers, GraphQL resolvers, WebSocket handlers, webhook consumers, background jobs) using `rg` / `Grep`.
2. Prioritize high-impact sinks:
   - AuthN / AuthZ middleware gaps (missing tenant/ownership checks → **BOLA/IDOR**, **BFLA**).
   - Dynamic SQL / ORM raw queries (**SQLi**), command execution (`exec`, `spawn`, `os.system` → **RCE**), server-side HTTP clients (**SSRF**), template rendering (**SSTI**), file paths (**Path Traversal**), XML/deserialization parsers.
   - Business-logic state transitions (race conditions, replayable coupons/tokens, mass assignment).
3. Record each concrete `entrypoint -> sink -> missing guard` hypothesis as a structured **fact** with exact `file:line` references.

### Phase 2 — Live Exploit Validation (Blackbox Proof)
Never report a finding based on static code alone when a live target is running:
1. Craft the minimal benign PoC request targeting the live endpoint **through LARVA's recording MITM proxy** (so the request/response pair is captured with cryptographic hashes).
2. For blind sinks, pair with the `oob-interactsh` skill to obtain out-of-band callback proof.
3. For client-side flaws (DOM XSS, CSRF, postMessage, auth flows), verify execution in headless Chromium via `playwright-cli`.
4. Confirm **PoE L3+** (observable unauthorized data access, state change, or confirmed execution) and collect counterevidence (e.g. compare unauthorized user B vs authorized user A).

### Phase 3 — Structured Triage Metadata
Every confirmed finding must include:
- Exact **CWE** identifier (e.g. `CWE-639`, `CWE-89`, `CWE-918`).
- Accurate **CVSS v3.1 vector** (e.g. `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`) in the report body so LARVA's Bug Bounty and SARIF exporters preserve the exact vector.
- Bound `proof` (and `baseline` when comparing authz) traffic snapshots.

### Phase 4 — Actionable Remediation & Patch Diff
When source code is available, append a **Remediation Patch** section to the finding's detailed report containing:
1. Root cause explanation tied to `file:line`.
2. A minimal, idiomatic **unified diff** (` ```diff `) fixing the flaw without breaking legitimate functionality.
3. A concrete **regression test** (unit test or negative `curl` assertion) that fails before the fix and passes after.
