---
name: network-service-audit
description: "Invoke this skill for network protocol auditing, service identification, SMB/WinRM/LDAP enumeration, password policy evaluation, and defensive protocol hardening."
---

# network-service-audit: Network Protocol & Service Assessment

This skill guides the agent through systematic evaluation of internal and perimeter network services (SMB, WinRM, SSH, LDAP, MSSQL, RDP), evaluating authentication posture and service configurations under authorized scopes.

## Operational Boundaries & Hard Gates

1. **Explicit IP / CIDR Authorization**: Strictly limit scans and queries to assigned IP ranges and hosts.
2. **Account Lockout Awareness**:
   - Always query and respect domain password lockout policies (`LockoutThreshold`, `LockoutDuration`) before testing any credentials.
   - Never exceed safe threshold limits (never more than 1 attempt per account per lockout window).
3. **No Destructive Password Spraying**: Prioritize null session checks, anonymous binds, and protocol signing verification over active authentication attempts.

---

## Methodology & Workflow

### 1. Protocol Signing & Encryption Checks (SMB, LDAP, MSSQL)
- **SMB Signing Verification**:
  Check if SMB signing is required or disabled:
  ```bash
  # Using NetExec / nxc or crackmapexec methodology
  nxc smb <Target-IP> --gen-relay-list smb_relayable_hosts.txt
  ```
  *Impact*: If SMB signing is disabled (`signing:False`), the host is vulnerable to NTLM Relay attacks.
- **LDAP Signing & Channel Binding**:
  Verify if LDAP signing is enforced on domain controllers (preventing LDAP relay over cleartext/TLS).

### 2. Anonymous & Guest Access Evaluation
- **SMB Null Sessions & IPC$ Enumeration**:
  ```bash
  nxc smb <Target-IP> -u '' -p '' --shares
  nxc smb <Target-IP> -u 'guest' -p '' --rid-brute
  ```
- **NFS Share Export Checking**:
  Check for root squashing and world-readable exports:
  ```bash
  showmount -e <Target-IP>
  ```

### 3. Service Banner & Vulnerable Protocol Discovery
- Detect obsolete protocols: SMBv1, SSLv2/SSLv3, TLS 1.0/1.1, Telnet, unencrypted FTP, unauthenticated VNC.
- Inspect MSSQL / Database endpoints for default sa passwords or excessive permissions:
  ```bash
  nxc mssql <Target-IP> -u 'sa' -p ''
  ```

---

## Defensive Remediations & Protocol Hardening

1. **Enforce SMB Signing Everywhere**:
   - GPO: `Microsoft network server: Digitally sign communications (always) = Enabled`.
   - GPO: `Microsoft network client: Digitally sign communications (always) = Enabled`.
2. **Disable Legacy Protocols**:
   - Disable SMBv1 across the entire fleet (`Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`).
   - Disable LLMNR and NetBIOS over TCP/IP to prevent poisoned name resolution (Responder).
3. **Enforce LDAP Channel Binding & Signing**:
   - Set `LDAPServerIntegrity = 2` on Domain Controllers.
