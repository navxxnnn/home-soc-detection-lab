# Investigation Report: DNS Tunneling

> **Draft template:** The timeline, alerts and tuning below are examples to
> replace with observed evidence. No live lab run is recorded here.

| Field | Value |
|-------|-------|
| Report ID | IR-05 |
| Date (UTC) | <FILL_IN: YYYY-MM-DD> |
| Analyst | Naveen Kumar H |
| Severity | Medium |
| MITRE ATT&CK | T1071.004 - Application Layer Protocol: DNS |
| Status | Draft |

## 1. Summary (what)
DNS tunneling activity from Ubuntu victim (10.10.20.30) using dnscat2 / iodine was detected by Suricata sids 1000020 and 1000021 (long DNS query labels and high DNS query rate).

## 2. Timeline (when)
| Time (UTC) | Source | Event |
|------------|--------|-------|
| <FILL_IN> | Suricata | Alert: LAB DNS long query label fired |
| <FILL_IN> | Suricata | Alert: LAB High DNS query rate from single host fired |
| <FILL_IN> | Zeek | DNS query log showing 200+ queries from single host |

## 3. Technical analysis (how)
- Attack path: Ubuntu victim → lab DNS resolver
- Tool: dnscat2 / iodine
- Key log lines: Suricata eve.json alert JSON, Zeek DNS.log (sanitized)
- Screenshot: `../docs/screenshots/05-dns-tunneling-alert.png`

## 4. Indicators of compromise
| Type | Value | Notes |
|------|-------|-------|
| IP | 10.10.20.30 | Lab victim (Ubuntu) |
| Port | 53 | DNS service |
| Label length | 40+ characters | Encoded DNS query labels |
| Query rate | 200+ per minute | High DNS volume from single host |

## 5. Detection logic
- Rule(s) that fired: Suricata sid 1000020 (`LAB DNS long query label`), sid 1000021 (`LAB High DNS query rate`)
- Why it works: PCRE match on 40+ char DNS labels; threshold on query volume per source
- False positives observed: None in lab environment
- Tuning applied: Label length 40+, rate 200 queries/60 seconds

## 6. Impact
DNS tunneling can be used for C2 communication, data exfiltration, and bypassing network controls that restrict other protocols.

## 7. Response recommendation (fix)
- Containment: Block DNS tunneling at firewall, restrict DNS to authorized resolvers
- Eradication: Remove tunneling tools, clean affected host
- Prevention: DNS filtering, DNS query rate limiting, DNS logs analysis, block unknown TLDs

## 8. Lessons learned
Combining two detection rules (label length + query rate) reduces false positives while catching both slow and fast DNS tunneling.
