---
name: active-directory-audit
description: "Invoke this skill to evaluate Active Directory security posture, domain trust relationships, Kerberos settings (Kerberoast/AS-REP exposure), BloodHound graph analysis, and identity hardening under authorized environments."
---

# active-directory-audit: Active Directory Security Posture & Identity Assessment

This skill guides the agent through systematic auditing of Active Directory (AD) configurations, domain policies, Kerberos architecture, and identity permissions within authorized enterprise scopes.

## Operational Boundaries & Hard Gates

1. **Authorized Scope Only**: Only query domain controllers and directory objects for authorized engagement domains.
2. **Read-Only Inspection**: Do not write to LDAP directory objects, modify ACLs, or reset account passwords unless instructed in an isolated lab scenario.
3. **No Domain Disruption**: Avoid mass unindexed LDAP queries that could exhaust Domain Controller CPU or bandwidth. Use indexed attributes and scoped paging.

---

## Methodology & Workflow

### Phase 1: Domain Information & Password Policies
- **Domain Baseline**:
  Extract password policies, lockout thresholds, and domain functional level:
  ```powershell
  Get-ADDefaultDomainPasswordPolicy
  Get-ADDomain | Select-Object Name, DomainMode, Forest
  ```
- **Password Posture Risks**:
  Verify if reversible encryption is enabled or if account lockouts are set too leniently.

### Phase 2: Kerberos Auditing (AS-REP & Kerberoasting Posture)
- **AS-REP Roasting Exposure**:
  Identify accounts configured with `Do not require Kerberos preauthentication` (`DONT_REQ_PREAUTH`):
  ```powershell
  Get-ADUser -Filter {DoesNotRequirePreAuth -eq $True} -Properties DoesNotRequirePreAuth, Description
  ```
- **Kerberoastable Service Accounts**:
  Find user accounts (not computer accounts) configured with a `ServicePrincipalName` (SPN), especially those belonging to privileged groups:
  ```powershell
  Get-ADUser -Filter {ServicePrincipalName -like "*"} -Properties ServicePrincipalName, MemberOf | Where-Object { $_.DistinguishedName -notmatch "CN=Computers" }
  ```

### Phase 3: Delegation & Trust Configuration
- **Unconstrained Delegation**:
  Accounts with unconstrained delegation can impersonate any user who authenticates to them:
  ```powershell
  Get-ADObject -Filter {UserAccountControl -band 0x080000} -Properties Name, DistinguishedName
  ```
- **Resource-Based Constrained Delegation (RBCD)**:
  Check for non-standard `msDS-AllowedToActOnBehalfOfOtherIdentity` attributes.

### Phase 4: BloodHound Graph & ACL Path Analysis
- Review ingested BloodHound graph data for critical attack paths:
  - `GenericAll` or `WriteDacl` permissions over domain administrators or sensitive security groups.
  - Non-privileged accounts capable of resetting passwords of privileged users (`ForceChangePassword`).
  - LAPS (Local Administrator Password Solution) coverage gaps across domain workstations and servers.

---

## Blue Team Detection & Hardening Recommendations

Every identified AD weakness must be paired with actionable hardening:
1. **Kerberos Hardening**:
   - Enable Kerberos Pre-Authentication on all user accounts (`DoesNotRequirePreAuth = False`).
   - Use Group Managed Service Accounts (gMSA) with 120-character rotating passwords for services requiring SPNs, mitigating Kerberoasting risk.
   - Enforce AES-256 encryption types; disable RC4-HMAC.
2. **Tiered Administration (Tier 0 / Tier 1 / Tier 2)**:
   - Isolate Domain Admin accounts; never allow them to log into workstations or low-security servers.
3. **Detection Telemetry (Event IDs)**:
   - Monitor Windows Event ID **4768** (TGT request) with ticket encryption type `0x17` (RC4) for AS-REP detection.
   - Monitor Windows Event ID **4769** (TGS request) with encryption type `0x17` for Kerberoasting activity.
