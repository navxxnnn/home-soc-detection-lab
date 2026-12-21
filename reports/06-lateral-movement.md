# Investigation Report: Lateral Movement

> **Draft template:** The timeline, alerts and tuning below are examples to
> replace with observed evidence. No live lab run is recorded here.

| Field | Value |
|-------|-------|
| Report ID | IR-06 |
| Date (UTC) | <FILL_IN: YYYY-MM-DD> |
| Analyst | Naveen Kumar H |
| Severity | High |
| MITRE ATT&CK | T1021.001 - Remote Desktop Protocol, T1021.002 - SMB/Windows Admin Shares, T1569.002 - Service Execution |
| Status | Draft |

## 1. Summary (what)
Lateral movement activity from compromised Windows victim was detected by Sigma rules `win_remote_service_install` and `win_rdp_logon_from_lab_attacker` (Event ID 7045 service install, Event ID 4624 LogonType 10 from attacker subnet).

## 2. Timeline (when)
| Time (UTC) | Source | Event |
|------------|--------|-------|
| <FILL_IN> | Wazuh / Security 4624 | Successful RDP logon (type 10) from 10.10.10.0/24 |
| <FILL_IN> | Wazuh / System 7045 | New service installed via writable path |
| <FILL_IN> | Sigma | win_remote_service_install, win_rdp_logon_from_lab_attacker fired |

## 3. Technical analysis (how)
- Attack path: Kali → Windows victim → lateral movement within victim network
- Tool: Atomic Red Team (T1021)
- Key log lines: Windows Security 4624, System 7045, Sigma alert JSON (sanitized)
- Screenshot: `../docs/screenshots/06-lateral-movement-alert.png`

## 4. Indicators of compromise
| Type | Value | Notes |
|------|-------|-------|
| Source IP | 10.10.10.0/24 | Lab attacker subnet |
| Target IP | 10.10.20.20 | Windows victim |
| Logon Type | 10 | Remote Interactive (RDP) |
| Event ID | 7045 | Service installed |
| Image Path | \ADMIN$\..., \Windows\Temp\... | Suspicious service binary location |

## 5. Detection logic
- Rule(s) that fired: Sigma `win_rdp_logon_from_lab_attacker`, Sigma `win_remote_service_install`
- Why it works: RDP logon from attacker subnet is anomalous; service installation from writable paths indicates lateral movement tooling
- False positives observed: None in lab environment
- Tuning applied: CIDR 10.10.10.0/24 for attacker subnet

## 6. Impact
Lateral movement allows attacker to pivot from initially compromised host to higher-value targets, deploy ransomware, exfiltrate data, and establish domain persistence.

## 7. Response recommendation (fix)
- Containment: Isolate affected hosts, disable compromised accounts
- Eradication: Remove unauthorized services, reset credentials, re-image hosts
- Prevention: Network segmentation, least privilege, EDR, restrict service installation, RDP access control

## 8. Lessons learned
Combining RDP logon detection with service install detection provides strong signal for lateral movement campaigns.
