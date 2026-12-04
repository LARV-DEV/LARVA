---
name: bugbounty-redteam
description: "Expert methodology for authorized Bug Bounty auditing, scope/permission verification, anti-informative impact validation, code/traffic security review, and submission-ready HackerOne/Bugcrowd report drafting with defensive regression tests."
---

# Bug Bounty & Security Assessment Methodology

This skill guides the agent through disciplined, authorized Bug Bounty auditing (web applications, APIs, open-source repositories, and local research instances) and high-quality report preparation tailored for HackerOne, Bugcrowd, Intigriti, and VRP portals.

---

## 1. Pre-Engagement Permission Gate (Mandatory Before Testing)

Never interact with a target until the following fields are verified against the **official program brief** (official links always supersede third-party directories). Any unverified field must be explicitly marked **`PENDING VERIFICATION`**:

| Field | Required Verification |
|---|---|
| **Program & Platform** | Official brief URL (Bugcrowd / HackerOne / VRP) and active submission channel. |
| **Exact Asset & Version** | In-scope domain, API host, repository, branch, or pinned software version. |
| **Permitted Accounts & Test Data** | Required account aliases/headers, dedicated test accounts only, never access or store third-party user data. |
| **Traffic & Rate Restrictions** | Automated scanner policy, max requests/second, forbidden endpoints (`/logout`, `/delete`, billing). |
| **AI / Confidentiality Rules** | Confirm whether program rules allow external LLM APIs; for private data, redact secrets/PII or keep review on public open-source code and synthetic data. |
| **Explicit Exclusions** | Out-of-scope subdomains, DoS/rate-limit issues, theoretical-only findings without demonstrated security boundary failure. |

---

## 2. Core Security Review Focus Areas

When auditing source code, local open-source instances, or HTTP traffic captured via LARVA's proxy (`127.0.0.1:8788`) or Burp Suite:

1. **Authorization & Multi-Tenant Boundaries (BOLA / IDOR / BFLA)**:
   - Identify every security boundary (which user, role, workspace, or tenant owns each resource).
   - Verify that authorization derives from server-side session/storage state, never solely from client-supplied identifiers.
   - Always test with **two distinct owned test accounts** (Account A vs. Account B) so ownership of the test evidence is indisputable.
2. **Server-Side Network & Egress Boundaries (SSRF)**:
   - Inspect webhook URLs, import/fetch endpoints, metadata/integration selectors, and custom HTTP headers.
   - Check whether server-side allowlists, DNS resolution guards, and internal network isolation (`127.0.0.1`, RFC1918, `169.254.169.254`) are enforced.
3. **Input Validation, Parsing & Policy Exceptions**:
   - Audit overly broad allowlist/WAF/auth exceptions (e.g., path-matching or validation bypasses where an exception meant for one workflow disables protection on others).
   - Check parameter parsing, serialization, SQL/template handling, and path resolution boundaries.
4. **Business Logic & State Transitions**:
   - Inspect multi-step workflows, role transitions, state caching/reuse, and concurrency guards.

---

## 3. Anti-"Informative" Validation Gate (3 Depth Questions)

Before treating any anomaly as a reportable Bug Bounty finding, answer all three questions with concrete evidence:

1. **What concrete security guarantee was violated?**
   - State the exact invariant (e.g., object-level authorization, cross-tenant data isolation, SSRF egress boundary, or authentication check). Do not present an isolated anomaly as proven impact.
2. **What evidence rules out the simplest benign explanation?**
   - Include **control / negative test cases** proving that the accessed object belongs to a different owned test account or restricted boundary, not public/own data.
   - Strictly separate **observed facts** from **hypothetical scenarios**.
3. **How is the root cause fixed and verified against regression?**
   - Identify the responsible component/check, propose a concrete fix, and include a minimal local regression test using **synthetic/fictitious data** proving the boundary holds.

---

## 4. Claim Corroboration & Evidence Hygiene

- Label every claim's evidence status clearly:
  - `Corroborated by primary evidence` (direct HTTP exchange, code trace, or local test output)
  - `Observed in local research instance`
  - `Hypothetical / unverified scenario` (never mix into proven impact)
  - `Pending verification`
- **Sanitize all evidence**: Mask API keys, session cookies, Bearer tokens, and never include real third-party personal data.
- Number every attachment/HTTP snapshot and state exactly what claim it backs.

---

## 5. Submission-Ready Report Template (6 Core Inputs — HackerOne / Bugcrowd)

Draft reports privately in Markdown first so the operator can review before submitting through the official portal:

### 1. Program & Asset
- **Program / Platform:** `[Name · Official Brief URL]`
- **In-Scope Asset / Version:** `[Domain / Endpoint / Repo + Commit or Version]`
- **Eligibility Rule:** `[Why this asset is in scope · mark PENDING if unconfirmed]`

### 2. Title & Summary
- **Title:** `[Vulnerability Class] in [Component/Endpoint] breaks [Security Guarantee]`
- **Summary (3 lines):** (a) What security control was expected to hold, (b) what was concretely observed, (c) the proven consequence.

### 3. Review Context & Reproducible Steps
- **Environment & Roles:** `[Local instance / Staging / Account A & Account B — synthetic test data only]`
- **Steps:** Clear, minimal, deterministic reproduction steps including a control/negative check proving ownership of the target test resource.

### 4. Numbered Redacted Evidence
- Attach/quote minimal sanitized HTTP request/response excerpts, Traffic IDs, or file/line code references (`file:line`), each mapped to the exact claim it proves.

### 5. Impact & Proposed Severity
- **Observed Impact:** Only what was directly demonstrated.
- **Potential Risk (Clearly Separated):** Realistic security boundary consequence if left unpatched.
- **Proposed Classification:** `[Proposed VRT / CVSS v3.1 vector — clearly marked as proposal for triage review]`

### 6. Remediation & Regression Check
- **Root Cause Fix:** Concrete server-side code or configuration change (e.g., enforcing `resource.owner_id == session.user_id` or strict server-side integration allowlists).
- **Regression Test:** Concrete positive + negative verification check preventing recurrence.
- **Pending Items Before Submission:** Explicit list of any details the operator must confirm in the official portal.
