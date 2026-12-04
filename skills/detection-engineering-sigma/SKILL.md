---
name: detection-engineering-sigma
description: "Invoke this skill to generate detection rules (Sigma, YARA, Suricata, Snort, KQL), design per-occurrence alert logic with positive/negative test cases, and validate SIEM/EDR telemetry."
---

# detection-engineering-sigma: Detection Engineering & Rule Authoring

This skill enables agents to function as Blue Team detection engineers, translating discovered vulnerabilities, command executions, or network behaviors into standardized, regression-tested detection signatures.

## Core Detection Standards

### 1. Sigma Rules (SIEM Agnostic)
For any command execution, process spawn, or registry manipulation identified during testing, generate a Sigma rule matching the activity:

```yaml
title: Potential Living-Off-The-Land Command Execution
id: 1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d
status: experimental
description: Detects suspicious command execution observed during assessment
references:
    - https://attack.mitre.org/tactics/TA0002/
author: LARVA Autonomous Defense Agent
date: 2026-11-23
logsource:
    category: process_creation
    product: windows
detection:
    selection_image:
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
            - '\wmic.exe'
    selection_flags:
        CommandLine|contains:
            - 'unquoted'
            - 'downloadstring'
            - 'bypass'
    condition: selection_image and selection_flags
falsepositives:
    - Administrative scripts
level: high
tags:
    - attack.execution
    - attack.t1059
```

### 2. YARA Signatures (File & Memory Artifacts)
For malicious payloads, suspicious scripts, or webshells discovered on target hosts:

```yara
rule Suspicious_Webshell_Pattern {
    meta:
        description = "Detects PHP/JSP webshell execution constructs"
        author = "LARVA Blue Team Agent"
        severity = "High"
    strings:
        $php1 = "passthru(" ascii nocase
        $php2 = "shell_exec(" ascii nocase
        $php3 = "system($_GET[" ascii nocase
        $eval = "eval(base64_decode(" ascii nocase
    condition:
        any of ($php*) or $eval
}
```

### 3. Suricata / Snort Rules (Network Telemetry)
For outbound beacons, command-and-control signatures, or unauthorized proxy traffic:

```snort
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LARVA Alert: Suspicious HTTP Outbound Shell Pattern"; flow:to_server,established; content:"/cmd.php?cmd="; http_uri; sid:1000001; rev:1;)
```

---

## Detection Rigor & Anti-Bypass Design (Per-Occurrence & Dual-Signal)

When designing or auditing SIEM/Sigma/KQL rules (e.g., for OpenSSH client behavior, LOLBins, or proxy configs):

1. **Pre-Authentication & Early-Stage Coverage**:
   - Never assume risky client/process behavior happens only after authentication succeeds. Check whether configuration directives or local helpers fire before authentication completes.
2. **Evaluate Exceptions Per Occurrence (Not Whole-Line Suppression)**:
   - Beware of `filter_benign` clauses applied to an entire command line: if a tool applies first-match precedence (such as OpenSSH `ssh_config` / `-o` options), appending an approved benign value alongside an anomalous one must **not** silence the alert.
   - Design logic so each approved exception only suppresses its own matching observation, preserving alerts for any unapproved occurrence.
3. **Dual-Signal Telemetry (Arguments + Parent-Child Process Tree)**:
   - Always pair command-line argument detection with **parent-child process creation telemetry** (Sysmon Event ID 1 / Windows 4688 / Linux `auditd`), covering cases where malicious behavior is loaded from a config file rather than CLI flags.
4. **Mandatory Positive + Negative Regression Test Matrix**:
   - Every proposed Sigma or KQL rule must include:
     - **True Positive (TP) cases**: synthetic events that MUST fire (including mixed benign + anomalous options).
     - **True Negative (TN) cases**: realistic legitimate administrative workflows that MUST NOT alert.
   - State clearly that real-world efficacy depends on each organization's telemetry quality and baseline allowlists.

---

## Telemetry Validation Checklist (Blue Team)

When evaluating an endpoint:
1. **Windows Event ID 4688 / Sysmon Event ID 1**: Verify process creation with command-line arguments and parent-child lineage.
2. **Windows Event ID 4624 / 4625**: Verify successful/failed logon telemetry.
3. **Windows Event ID 7045**: Verify new service installation (critical for persistence checks).
4. **Linux Auditd**: Verify `/var/log/audit/audit.log` captures `execve` system calls for untrusted users.
