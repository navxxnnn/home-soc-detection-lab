# Investigation Report: C2 Beaconing

> **Draft template:** The timeline, alerts and tuning below are examples to
> replace with observed evidence. No live lab run is recorded here.

| Field | Value |
|-------|-------|
| Report ID | IR-03 |
| Date (UTC) | <FILL_IN: YYYY-MM-DD> |
| Analyst | Naveen Kumar H |
| Severity | High |
| MITRE ATT&CK | T1071 - Application Layer Protocol |
| Status | Draft |

## 1. Summary (what)
C2-style beaconing from Windows victim (10.10.20.20) to attacker C2 (10.10.10.10:443) was detected by `scripts/beacon_detector.py` on Zeek conn.log with score 0.938.

## 2. Timeline (when)
| Time (UTC) | Source | Event |
|------------|--------|-------|
| <FILL_IN> | Zeek conn.log | Regular 58.7s interval connections from 10.10.20.20 to 10.10.10.10:443 |
| <FILL_IN> | beacon_detector.py | Beacon flagged: score 0.938, 80 connections |

## 3. Technical analysis (how)
- Attack path: Windows victim → external C2 (lab attacker)
- Tool: Sliver / Metasploit C2 framework
- Key log lines: Zeek conn.log TSV entries, beacon_detector.py output
- Screenshot: `../docs/screenshots/03-beacon-detector-output.png`

## 4. Indicators of compromise
| Type | Value | Notes |
|------|-------|-------|
| IP | 10.10.10.10 | C2 server (lab attacker) |
| Port | 443 | HTTPS / C2 channel |
| Interval | ~58.7 seconds | Beacon heartbeat interval |
| Score | 0.938 | Beacon detector confidence score |

## 5. Detection logic
- Rule(s) that fired: `scripts/beacon_detector.py` (Python C2 beacon scoring)
- Why it works: Measures interval regularity (jitter-tolerant) and size regularity; combines into 0-1 score
- False positives observed: None in lab environment
- Tuning applied: Default threshold 0.8, min-conns 10

## 6. Impact
C2 beaconing indicates an active foothold in the victim host, allowing remote command execution, data exfiltration, and further lateral movement.

## 7. Response recommendation (fix)
- Containment: Isolate infected host from network, block C2 IP at firewall
- Eradication: Re-image host, remove malware persistence
- Prevention: Egress filtering, DNS monitoring, endpoint detection and response (EDR)

## 8. Lessons learned
Beacon detector successfully separated regular C2 traffic from background HTTP noise. Interval-based scoring is effective against jitter-tolerant beacons.
