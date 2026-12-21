# Investigation Report: Payload Download

> **Draft template:** The timeline, alerts and tuning below are examples to
> replace with observed evidence. No live lab run is recorded here.

| Field | Value |
|-------|-------|
| Report ID | IR-07 |
| Date (UTC) | <FILL_IN: YYYY-MM-DD> |
| Analyst | Naveen Kumar H |
| Severity | High |
| MITRE ATT&CK | T1105 - Ingress Tool Transfer |
| Status | Draft |

## 1. Summary (what)
Payload download activity from simulated web server to Windows victim was detected by Suricata sids 1000030 and 1000031, and Sigma rule `win_certutil_download`.

## 2. Timeline (when)
| Time (UTC) | Source | Event |
|------------|--------|-------|
| <FILL_IN> | Suricata | Alert: LAB HTTP request for executable or script file fired |
| <FILL_IN> | Suricata | Alert: LAB PE executable downloaded over HTTP fired |
| <FILL_IN> | Wazuh / Process Creation | certutil.exe executed with urlcache/verifyctl |

## 3. Technical analysis (how)
- Attack path: Simulated web server → Windows victim (HTTP download)
- Tool: Simulated web server, certutil.exe
- Key log lines: Suricata eve.json alert JSON, Windows Process Creation events (sanitized)
- Screenshot: `../docs/screenshots/07-payload-download-alert.png`

## 4. Indicators of compromise
| Type | Value | Notes |
|------|-------|-------|
| URL | <FILL_IN> | Simulated web server URL |
| File type | .exe | PE executable downloaded |
| Process | certutil.exe | Living-off-the-land binary |
| Command | -urlcache, -verifyctl | certutil download flags |

## 5. Detection logic
- Rule(s) that fired: Suricata sid 1000030, sid 1000031, Sigma `win_certutil_download`
- Why it works: Suricata matches HTTP URI extensions and MZ header; Sigma matches certutil command-line patterns
- False positives observed: None in lab environment
- Tuning applied: File extension list (exe, dll, scr, ps1, hta, vbs, bat)

## 6. Impact
Successful payload download enables malware installation, ransomware deployment, credential theft, and full system compromise.

## 7. Response recommendation (fix)
- Containment: Block download source at firewall, quarantine affected host
- Eradication: Remove downloaded payload, kill certutil processes, re-image host
- Prevention: Web filtering, application allowlisting, restrict certutil usage, user awareness training

## 8. Lessons learned
Living-off-the-land binaries like certutil are commonly used by attackers; monitoring their command-line arguments is critical for detection.
