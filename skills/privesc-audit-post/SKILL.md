---
name: privesc-audit-post
description: "Invoke this skill to audit local system posture, detect privilege escalation vectors, analyze SUID binaries, unquoted service paths, sudo permissions, and formulate remediation advice on Linux and Windows hosts."
---

# privesc-audit-post: Host Privilege & Misconfiguration Auditing

This skill guides the agent through methodical enumeration of local system security postures, identifying privilege escalation risks and security misconfigurations on authorized Linux and Windows endpoints.

## Operational Boundaries & Hard Gates

1. **Strict Non-Destructive Auditing**: Only inspect permissions, configurations, file ownership, and service states. Never modify, overwrite, or delete system binaries, credentials, or service configurations.
2. **Authorized Test Scope**: Only run auditing commands on systems where explicit authorization has been granted.
3. **No Weaponized Payloads**: Focus on identifying root causes, evaluating exploitation feasibility, and providing defensive hardening steps. Do not execute destructive exploits or replace binary paths.

---

## Methodology & Workflow

### Section A: Linux System Auditing

#### 1. Sudo Configuration & SUID/SGID Binaries
- Inspect sudo permissions:
  ```bash
  sudo -l 2>/dev/null
  ```
- Find non-standard SUID/SGID files:
  ```bash
  find / -perm -4000 -type f -exec ls -la {} + 2>/dev/null
  find / -perm -2000 -type f -exec ls -la {} + 2>/dev/null
  ```
- Compare discovered binaries against GTFOBins categories (e.g. `vim`, `find`, `nmap`, `bash`, `python` with SUID bit set).

#### 2. Linux Capabilities
- Audit process capabilities:
  ```bash
  getcap -r / 2>/dev/null
  ```
  Look for high-risk capabilities like `cap_setuid+ep`, `cap_net_admin+ep`, or `cap_sys_admin+ep`.

#### 3. Cron Jobs & World-Writable Paths
- Inspect crontab and system timers:
  ```bash
  cat /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* 2>/dev/null
  systemctl list-timers --all
  ```
- Check for world-writable scripts or PATH hijack opportunities:
  ```bash
  find /etc /var /opt /usr/local -writable -type f 2>/dev/null
  ```

---

### Section B: Windows System Auditing

#### 1. Unquoted Service Paths (Living-off-the-Land Technique from RedTeam-Tools)
Identify Windows services whose executable paths contain spaces and are unquoted:
```powershell
# Native WMI query without external dependencies
wmic service get name,displayname,pathname,startmode | findstr /i "Auto" | findstr /i /v "C:\Windows\\" | findstr /i /v """
```
Or via PowerShell:
```powershell
Get-CimInstance win32_service | Where-Object { $_.PathName -notmatch '^"' -and $_.PathName -match '\s' -and $_.PathName -notmatch '^C:\\Windows' } | Select-Object Name, DisplayName, PathName, StartMode
```

#### 2. Service Permissions & Binary Modifiability
Check if the current user or `Authenticated Users` has write access to the service binary directory:
```cmd
icacls "C:\Program Files\TargetApp\"
```

#### 3. AlwaysInstallElevated & Registry Keys
Check if MSI packages are configured to run with elevated SYSTEM rights:
```powershell
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

#### 4. Credential & DPAPI Looting Risks
Audit stored credentials in browser profiles or credential manager:
```powershell
cmdkey /list
```

---

## Defensive Remediations & Hardening

Every finding identified must include a concrete remediation:
- **Unquoted Service Paths**: Quote the executable path in the registry under `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>` -> `ImagePath = "C:\Path With Spaces\service.exe"`.
- **SUID/SGID Removal**: Strip unnecessary SUID bits using `chmod u-s /path/to/binary`.
- **Sudo Hardening**: Require passwords for all commands (`NOPASSWD` elimination) and avoid assigning wildcards to script interpreters.
- **AlwaysInstallElevated**: Ensure `AlwaysInstallElevated` is set to `0` in Group Policy.
