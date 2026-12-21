# Investigation Report: Encoded PowerShell

| Field | Value |
|-------|-------|
| Report ID | IR-08 |
| Date (UTC) | <FILL_IN: YYYY-MM-DD> |
| Analyst | Naveen Kumar H |
| Severity | Medium |
| MITRE ATT&CK | T1059.001 - PowerShell |
| Status | Closed (lab simulation) |

## 1. Summary (what)
Encoded PowerShell command execution detected by Sigma rule `win_powershell_encoded_command` on Windows victim (Event ID 1 / 4688 process creation with Base64-encoded command).

## 2. Timeline (when)
| Time (UTC) | Source | Event |
|------------|--------|-------|
| <FILL_IN> | Wazuh / Sysmon Event 1 | Process creation: powershell.exe with -enc flag |
| <FILL_IN> | Sigma | win_powershell_encoded_command fired |

## 3. Technical analysis (how)
- Attack path: Atomic Red Team → Windows victim
- Tool: Atomic Red Team (T1059.001)
- Key log lines: Sysmon Event 1, Windows Security 4688, Sigma alert JSON (sanitized)
- Screenshot: `../docs/screenshots/08-encoded-powershell-alert.png`

## 4. Indicators of compromise
| Type | Value | Notes |
|------|-------|-------|
| Process | powershell.exe / pwsh.exe | PowerShell host |
| Command Line | -enc, -e, -EncodedCommand, -ec | Base64-encoded command flag |
| Parent Process | <FILL_IN> | Parent process that spawned PowerShell |

## 5. Detection logic
- Rule(s) that fired: Sigma `win_powershell_encoded_command`
- Why it works: Matches powershell.exe/pwsh.exe with Base64 encoding flags in command line
- False positives observed: Admin scripts (SCCM, Intune) may match - baseline and exclude known management paths
- Tuning applied: Exclude known admin parent processes

## 6. Impact
Encoded PowerShell is used to hide malicious payloads, download additional tools, execute in-memory attacks, and bypass signature-based detection.

## 7. Response recommendation (fix)
- Containment: Kill suspicious PowerShell processes, isolate host
- Eradication: Remove persistence mechanisms, re-image if needed
- Prevention: PowerShell Script Block Logging, Constrained Language Mode, application allowlisting, EDR

## 8. Lessons learned
Base64-encoded PowerShell is a common obfuscation technique; combining process creation monitoring with command-line analysis is essential.
