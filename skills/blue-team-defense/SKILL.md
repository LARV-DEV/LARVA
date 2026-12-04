---
name: blue-team-defense
description: "Invoke this skill for defensive posture evaluation, detection engineering, SIEM/Sysmon log verification, AppLocker/WDAC rule review, and incident mitigation guidance."
---

# blue-team-defense: Defensive Posture Verification & Hardening

This skill guides the agent in supporting Blue Team, SOC analysts, and security engineers in evaluating defensive controls, validating detection coverage, auditing security logs, and generating actionable remediation blueprints.

## Operational Scope & Objectives

1. **Detection Engineering**: Formulate detection logic (Sigma rules, Splunk SPL, Elastic KQL, Suricata rules) based on observed adversarial tactics.
2. **Telemetry Validation**: Verify whether critical security events (process creation, network connections, credential access attempts) generate actionable alerts in the SIEM/EDR.
3. **Application Control Auditing**: Review AppLocker, Windows Defender Application Control (WDAC), and Linux SELinux/AppArmor policies for bypass gaps.
4. **Hardening Guidance**: Deliver specific, copy-pasteable configuration baselines (GPO settings, CIS benchmarks, kernel parameter hardening).

---

## Methodology & Workflow

### Phase 1: Security Telemetry & Audit Policy Verification
Ensure target environments are properly generating audit logs:
- **Windows Advanced Audit Policy**:
  - `Process Creation` (Event ID 4688) with command-line auditing enabled (`ProcessCreationIncludeCmdLine_Enabled = 1`).
  - `Account Logon` / `Logon Events` (Event IDs 4624, 4625, 4648, 4672).
  - `Kerberos Service Ticket Operations` (Event IDs 4768, 4769, 4771).
  - `PowerShell Script Block Logging` (Event ID 4104) and Transcription.
- **Linux Auditd & Syslog Configuration**:
  - Verify `/etc/audit/rules.d/audit.rules` for execution monitoring on `/bin`, `/usr/bin`, and `/etc/sudoers`.

### Phase 2: Countering Common Red Team Evasion Techniques
Address techniques documented in RedTeam-Tools:
- **Disabling Defender / PsSuspend Attacks**:
  - *Threat*: Attackers suspending `MsMpEng.exe` or clearing signature caches using `MpCmdRun.exe -RemoveDefinitions`.
  - *Defense*: Enable Microsoft Defender **Tamper Protection** via Intune/GPO; alert on `MpCmdRun.exe` executed with `-RemoveDefinitions` or `-SignatureUpdate`.
- **AppLocker & WDAC Bypass Review**:
  - *Threat*: Execution via living-off-the-land binaries (LOLBins) or writable paths (e.g., `C:\Windows\Tasks`, `C:\Windows\Temp`).
  - *Defense*: Enforce rule conditions on Publisher/Hash rather than Path; block known LOLBins using Microsoft's recommended block list.
- **Unquoted Service Paths**:
  - *Defense*: Automatically detect and quote unquoted registry paths using remediation scripts.

### Phase 3: Detection Logic & Sigma Rule Authoring
When evaluating an attack vector or vulnerability, generate standard Sigma detection rules:
```yaml
title: Detect Suspicious Living-Off-The-Land Service Query
status: test
description: Detects unquoted service path enumeration via wmic or PowerShell
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith:
            - '\wmic.exe'
        CommandLine|contains|all:
            - 'service'
            - 'findstr'
    condition: selection
level: medium
```

### Phase 4: Remediation Plan & Hardening Checklist
Structure recommendations with:
1. **Immediate Quick Wins** (e.g. disabling legacy protocols like SMBv1, NTLMv1, LLMNR, mDNS).
2. **Short-Term Tactical Mitigations** (e.g. enforcing LAPS, isolating Domain Admins, configuring AppLocker).
3. **Long-Term Strategic Hardening** (e.g. Zero Trust architecture, Tiered Administrative Model, PAM solution).
