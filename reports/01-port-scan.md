# Investigation Report: Port Scan

> **Draft template:** The timeline, alerts and tuning below are examples to
> replace with observed evidence. No live lab run is recorded here.

| Field | Value |
|-------|-------|
| Report ID | IR-01 |
| Date (UTC) | <FILL_IN: YYYY-MM-DD> |
| Analyst | Naveen Kumar H |
| Severity | Low |
| MITRE ATT&CK | T1046 - Network Service Discovery |
| Status | Draft |

## 1. Summary (what)
Nmap SYN scan from Kali (10.10.10.10) against victim subnet 10.10.20.0/24 was detected by Suricata sid 1000010 on the monitoring sensor.

## 2. Timeline (when)
| Time (UTC) | Source | Event |
|------------|--------|-------|
| <FILL_IN> | Suricata | Alert: LAB TCP SYN port scan fired |
| <FILL_IN> | Zeek | Connection log entries from 10.10.10.10 to multiple ports on 10.10.20.x |

## 3. Technical analysis (how)
- Attack path: Kali → pfSense → Victim subnet
- Tool: Nmap
- Key log lines: Suricata eve.json alert JSON (sanitized)
- Screenshot: `../docs/screenshots/01-portscan-alert.png`

## 4. Indicators of compromise
| Type | Value | Notes |
|------|-------|-------|
| IP | 10.10.10.10 | Lab attacker (Kali) |
| Port | 1-1000 | Scanned range |

## 5. Detection logic
- Rule(s) that fired: Suricata sid 1000010 (`LAB TCP SYN port scan`)
- Why it works: Threshold of 50 SYN packets from one source in 10 seconds triggers alert
- False positives observed: None in lab environment
- Tuning applied: Default threshold used

## 6. Impact
In a real environment, this would reveal open services and potential entry points for further exploitation.

## 7. Response recommendation (fix)
- Containment: Block attacker IP at firewall
- Eradication: Remove any discovered services
- Prevention: Rate-limit SYN packets, deploy IDS/IPS, disable unused services

## 8. Lessons learned
Threshold of 50 SYNs in 10 seconds detected the scan quickly. Consider lowering threshold for slow scans.
