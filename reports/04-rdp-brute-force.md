# Investigation Report: RDP Brute Force

> **Draft template:** The timeline, alerts and tuning below are examples to
> replace with observed evidence. No live lab run is recorded here.

| Field | Value |
|-------|-------|
| Report ID | IR-04 |
| Date (UTC) | <FILL_IN: YYYY-MM-DD> |
| Analyst | Naveen Kumar H |
| Severity | Medium |
| MITRE ATT&CK | T1110 - Brute Force |
| Status | Draft |

## 1. Summary (what)
Hydra RDP brute force attack from Kali (10.10.10.10) against Windows victim (10.10.20.20:3389) was detected by Suricata sid 1000002 and Sigma rule `win_failed_logon_bruteforce`.

## 2. Timeline (when)
| Time (UTC) | Source | Event |
|------------|--------|-------|
| <FILL_IN> | Suricata | Alert: LAB RDP connection burst fired |
| <FILL_IN> | Zeek | Multiple new RDP connections from 10.10.10.10 to 10.10.20.20:3389 |
| <FILL_IN> | Wazuh / Security 4625 | Windows failed logon events logged |

## 3. Technical analysis (how)
- Attack path: Kali → pfSense → Windows victim
- Tool: Hydra
- Key log lines: Suricata eve.json alert JSON, Windows Security event log 4625 (sanitized)
- Screenshot: `../docs/screenshots/04-rdp-bruteforce-alert.png`

## 4. Indicators of compromise
| Type | Value | Notes |
|------|-------|-------|
| IP | 10.10.10.10 | Lab attacker (Kali) |
| Port | 3389 | RDP service |
| Logon Type | 10 | Remote Interactive (RDP) |

## 5. Detection logic
- Rule(s) that fired: Suricata sid 1000002 (`LAB RDP connection burst`), Sigma `win_failed_logon_bruteforce`
- Why it works: Suricata thresholds on new RDP connections; Sigma correlates Event ID 4625 with LogonType 3 or 10
- False positives observed: None in lab environment
- Tuning applied: Threshold set to 10 connections in 60 seconds

## 6. Impact
Successful RDP brute force would grant attacker full graphical access to the Windows victim, enabling credential theft, ransomware deployment, and domain compromise.

## 7. Response recommendation (fix)
- Containment: Block source IP at firewall, disable compromised accounts
- Eradication: Reset passwords, remove unauthorized RDP sessions
- Prevention: Network-level RDP restriction, MFA, account lockout, RDP gateway

## 8. Lessons learned
Network-level detection of RDP SYN attempts provides early warning before successful authentication occurs.
