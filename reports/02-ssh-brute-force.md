# Investigation Report: SSH Brute Force

> **Draft template:** The timeline, alerts and tuning below are examples to
> replace with observed evidence. No live lab run is recorded here.

| Field | Value |
|-------|-------|
| Report ID | IR-02 |
| Date (UTC) | <FILL_IN: YYYY-MM-DD> |
| Analyst | Naveen Kumar H |
| Severity | Medium |
| MITRE ATT&CK | T1110 - Brute Force |
| Status | Draft |

## 1. Summary (what)
Hydra SSH brute force attack from Kali (10.10.10.10) against Ubuntu victim (10.10.20.30:22) was detected by Suricata sid 1000001 and Sigma rule `lnx_sshd_failed_password`.

## 2. Timeline (when)
| Time (UTC) | Source | Event |
|------------|--------|-------|
| <FILL_IN> | Suricata | Alert: LAB SSH connection burst fired |
| <FILL_IN> | Zeek | Multiple new SSH connections from 10.10.10.10 to 10.10.20.30:22 |
| <FILL_IN> | Wazuh / auth.log | SSH authentication failures logged |

## 3. Technical analysis (how)
- Attack path: Kali → pfSense → Ubuntu victim
- Tool: Hydra
- Key log lines: Suricata eve.json alert JSON, auth.log entries (sanitized)
- Screenshot: `../docs/screenshots/02-ssh-bruteforce-alert.png`

## 4. Indicators of compromise
| Type | Value | Notes |
|------|-------|-------|
| IP | 10.10.10.10 | Lab attacker (Kali) |
| Port | 22 | SSH service |
| User | multiple | Attempted usernames from Hydra wordlist |

## 5. Detection logic
- Rule(s) that fired: Suricata sid 1000001 (`LAB SSH connection burst`), Sigma `lnx_sshd_failed_password`
- Why it works: Suricata thresholds on new SSH connections; Sigma correlates `Failed password` keywords in auth.log
- False positives observed: None in lab environment
- Tuning applied: Threshold set to 5 connections in 60 seconds

## 6. Impact
Successful brute force would grant attacker SSH access to the victim host, enabling lateral movement and data exfiltration.

## 7. Response recommendation (fix)
- Containment: Block source IP at firewall, disable compromised accounts
- Eradication: Reset passwords, remove unauthorized SSH keys
- Prevention: Enforce key-based auth, fail2ban, account lockout policies, MFA

## 8. Lessons learned
Correlating Suricata network alerts with auth.log host logs confirmed the attack. Network-only detection would have missed successful logins.
