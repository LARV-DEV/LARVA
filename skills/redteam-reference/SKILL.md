---
name: redteam-reference
description: "Invoke this skill as an authoritative index and reference matrix of red team methodologies, tool mappings across MITRE ATT&CK tactics, and defensive evaluation tips."
---

# redteam-reference: Red Team & Security Assessment Tool Matrix

This skill serves as a comprehensive reference guide synthesizing tools, concepts, and command patterns referenced across the RedTeam-Tools taxonomy and MITRE ATT&CK enterprise matrix.

---

## MITRE ATT&CK Tactic Mapping & Tool Taxonomy

| MITRE ATT&CK Tactic | Focus Areas | Key Reference Tools & Techniques | Primary Defensive Controls |
|---|---|---|---|
| **Reconnaissance (TA0043)** | OSINT, Attack Surface, Subdomains | `subfinder`, `httpx`, `crt.sh`, `spiderfoot`, `dnsrecon`, `CloudBrute`, `trufflehog` | DNS monitoring, Certificate Transparency alerts, public repo scanning |
| **Resource Development (TA0042)** | Payload structure, Obfuscation, Infrastructure | `msfvenom`, `Freeze`, `Chimera`, `Shellter` | EDR behavioral analysis, AMSI, Script Block Logging |
| **Initial Access (TA0001)** | External exposure, Phishing posture, Credential stuffing | `CredMaster`, `TREVORspray`, `Hydra`, `evilgophish` | MFA enforcement, conditional access, rate limiting, WAF |
| **Execution (TA0002)** | Command execution, LOLBins, Scripting | `evil-winrm`, `Responder`, `Donut`, `PowerSploit` | AppLocker, WDAC, restricted PowerShell Language Mode |
| **Persistence (TA0003)** | Scheduled tasks, Service creation, Tunneling | `ligolo-ng`, `SharPersist`, `Impacket` | Scheduled task auditing, autorun telemetry, netflow analysis |
| **Privilege Escalation (TA0004)** | SUID, Sudo, Unquoted paths, Token impersonation | `LinPEAS`, `WinPEAS`, `SharpUp`, `BeRoot` | Least privilege, file permission hardening, LAPS |
| **Defense Evasion (TA0005)** | Anti-analysis, AMSI bypass, EDR analysis | `Invoke-Obfuscation`, `ScareCrow`, `SharpBlock` | Tamper Protection, kernel-level EDR drivers, behavioral telemetry |
| **Credential Access (TA0006)** | LSASS dumping, Hash extraction, DPAPI | `Mimikatz`, `nanodump`, `dploot`, `hashcat`, `LaZagne` | LSA Protection (RunAsPPL), Credential Guard, DPAPI backup key security |
| **Discovery (TA0007)** | AD discovery, Network scanning, BloodHound | `BloodHound`, `ADRecon`, `Seatbelt`, `PingCastle` | Honey tokens, LDAP query rate monitoring, restricted RPC endpoints |
| **Lateral Movement (TA0008)** | SMB execution, WinRM, WMI, RPC coercion | `psexec`, `Coercer`, `Impacket (wmiexec)` | Host-based firewalls, SMB signing, RPC filtering |
| **Command & Control (TA0011)** | HTTP/DNS tunneling, C2 infrastructure | `Havoc`, `Covenant`, `Merlin`, `dnscat2` | Outbound proxy TLS inspection, DNS sinkholing, JA3/JA4 fingerprinting |

---

## Notable Practical Tips (from RedTeam-Tools)

1. **Unquoted Service Paths Without PowerUp**:
   Query Windows services natively with `wmic service get name,displayname,pathname,startmode` and filter for unquoted spaces outside `C:\Windows\`.
2. **Checking AppLocker Rules**:
   Inspect AppLocker XML configurations in `C:\Windows\System32\AppLocker\` or query via PowerShell `Get-AppLockerPolicy -Effective -Xml`.
3. **Living-Off-The-Land Port Scanning**:
   Use native PowerShell `Test-NetConnection -ComputerName <IP> -Port <Port>` or bash `/dev/tcp/<IP>/<Port>` without requiring external scanners on restricted targets.
4. **Proxy-Aware PowerShell Downloads**:
   Ensure proxy configurations are respected using `[System.Net.WebRequest]::DefaultWebProxy.Credentials = [System.Net.CredentialCache]::DefaultCredentials`.

---

## Assessment & Reporting Best Practices

When operating in LARVA:
1. **Document Every Step**: Bind traffic and evidence snapshots to findings using LARVA's `evidence` and `finding_traffic_bindings` models.
2. **Clear Severities**:
   - **Critical**: Remote Code Execution, Pre-Auth Administrative Takeover, Exposed Cloud Root Keys.
   - **High**: BOLA/IDOR affecting sensitive data, Authentication Bypass, Stored XSS in admin contexts.
   - **Medium**: CSRF on state-changing actions, Information Disclosure with business impact, Permissive CORS.
   - **Low / Informational**: Missing security headers, SSL/TLS cipher suites, verbose error messages.
3. **Actionable Remediation**: Always provide exact code changes or configuration snippets so engineering teams can implement immediate fixes.
