---
name: compliance-hardening
description: "Invoke this skill to perform automated compliance auditing, CIS Benchmark gap analysis, Lynis security evaluations, and produce executive-ready hardening roadmaps."
---

# compliance-hardening: Compliance Auditing & System Hardening Roadmaps

This skill guides the agent in conducting structured compliance and configuration audits (CIS Benchmarks, NIST CSF, ISO 27001 baseline checks) on authorized Linux and Windows infrastructure.

## Operational Objectives

1. **Baseline Assessment**: Measure system configurations against recognized security standards (CIS Level 1 & Level 2).
2. **Defensive Gap Identification**: Detect missing patches, excessive user rights, unencrypted data stores, and auditing gaps.
3. **Hardening Automation**: Output ready-to-deploy configuration code (Ansible playbooks, PowerShell Desired State Configuration, GPO export formats) to remediate identified gaps.

---

## Methodology & Workflow

### 1. Linux System Hardening Audit (Lynis / CIS Methodology)
- **Kernel Parameter Hardening (`/etc/sysctl.d/99-security.conf`)**:
  - Restrict dmesg access: `kernel.dmesg_restrict = 1`
  - Restrict kptr access: `kernel.kptr_restrict = 2`
  - Disable core dumps: `fs.suid_dumpable = 0`
  - Prevent SYN flood attacks: `net.ipv4.tcp_syncookies = 1`
  - Disable IP forwarding: `net.ipv4.ip_forward = 0`
  - Disable ICMP redirects: `net.ipv4.conf.all.accept_redirects = 0`
- **SSH Daemon Hardening (`/etc/ssh/sshd_config`)**:
  - `PermitRootLogin no`
  - `PasswordAuthentication no`
  - `MaxAuthTries 3`
  - `X11Forwarding no`
  - `KexAlgorithms curve25519-sha256@libssh.org,diffie-hellman-group-exchange-sha256`

### 2. Windows System Hardening Audit (CIS Level 1)
- **Account Policies**:
  - Minimum password length: >= 14 characters.
  - Account lockout threshold: 5 invalid attempts within 15 minutes.
- **User Rights Assignment (GPO)**:
  - Restrict `Access this computer from the network` to authenticated users only.
  - Deny log on as a batch job / service to unprivileged local accounts.
- **Credential Protection**:
  - Enable LSA Protection (`RunAsPPL = 1`).
  - Enable Credential Guard on supported hardware (VBS).

---

## Output & Actionable Reporting

Structure every compliance report into three tiers:
1. **Critical Non-Compliances**: Immediate security threats (e.g. root SSH enabled with password, SMB signing disabled).
2. **Medium Configuration Drift**: Audit logging gaps, permissive file permissions on log directories.
3. **Automated Fix Script**: Provide idempotent bash or PowerShell scripts to enforce the recommended baseline.
