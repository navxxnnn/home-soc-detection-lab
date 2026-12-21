# Roadmap & Status

[![Status](https://img.shields.io/badge/status-detections%20%26%20tooling%20complete-blue)](README.md)
[![Lab](https://img.shields.io/badge/lab%20validation-next-lightgrey)](docs/attack-simulation-plan.md)

**Current state:** the detection library, Python tooling, tests and CI are
complete and passing. The remaining work is building the virtual lab and
validating each rule against live attack traffic, then publishing the evidence
(PCAPs, screenshots, investigation reports).

## Status by area

| Area | Deliverables | Status |
|------|--------------|--------|
| Lab design | Network/IP plan, VM sizing, build order, attack simulation plan | ✅ Done |
| Detection engineering | 7 Suricata rules, 6 Sigma rules, ATT&CK mapping, detection catalog | ✅ Done |
| Python tooling | `beacon_detector.py` (Zeek C2 beaconing), `secrets_check.py` (leak scanner) | ✅ Done |
| Testing & CI | pytest suite (detector, parsers, rule lint, schema/condition checks, secrets check), GitHub Actions | ✅ Done |
| Repository polish | README, roadmap, contributing guide, security policy, report template, license | ✅ Done |
| Lab build | pfSense/OPNsense, Kali, Windows + Ubuntu victims, sensor, SIEM | 🔜 Next |
| Attack simulation & capture | Run the 8 planned simulations, save sanitised PCAPs, confirm each rule fires | 🔜 Planned |
| Investigation write-ups | 8 report templates written; filled reports from real lab runs pending | ⚠️ Templates ready |

## Phase checklist

- [x] Lab architecture, IP plan and setup guide documented
- [x] Suricata and Sigma detections written and mapped to MITRE ATT&CK
- [x] Beacon detector implemented, unit-tested and demoed on sample `conn.log`
- [x] Secrets / public-IP pre-push scanner implemented and tested
- [x] CI runs tests, rule validation and secrets scan on every push
- [x] MIT license, report template and PCAP policy in place

## Next: lab validation

- [ ] Lab runs and logs from both victims reach the SIEM
- [ ] At least 5 attacks simulated and sanitised PCAPs saved in `pcaps/`
- [ ] Each rule verified against captured traffic (alert JSON / SIEM screenshot)
- [x] 8 investigation report templates written (`reports/01-*.md` through `08-*.md`)
- [ ] 3+ investigation reports filled with real lab data
- [ ] Screenshots added to `docs/screenshots/`
- [ ] Repository topics, description and website set on GitHub

## Tracking rules validated in the lab

| # | Simulation | Expected detection(s) | Validated |
|---|------------|-----------------------|-----------|
| 1 | Port scan (Nmap) | Suricata sid 1000010 | ☐ |
| 2 | SSH brute force (Hydra) | Suricata sid 1000001, Sigma `lnx_sshd_failed_password` | ☐ |
| 3 | RDP brute force (Hydra) | Suricata sid 1000002, Sigma `win_failed_logon_bruteforce` | ☐ |
| 4 | DNS tunneling (dnscat2 / iodine) | Suricata sid 1000020, 1000021 | ☐ |
| 5 | C2 beaconing (Sliver / Metasploit) | `scripts/beacon_detector.py` | ☐ |
| 6 | Lateral movement (Atomic Red Team) | Sigma `win_remote_service_install`, `win_rdp_logon_from_lab_attacker` | ☐ |
| 7 | Payload download (simulated web server) | Suricata sid 1000030, 1000031, Sigma `win_certutil_download` | ☐ |
| 8 | Encoded PowerShell (Atomic Red Team) | Sigma `win_powershell_encoded_command` | ☐ |

The [Encoded PowerShell replay](reports/08-encoded-powershell.md) produced one
offline Zircolite match from synthetic events. The checkbox tracks live lab
validation and remains open.

See [docs/attack-simulation-plan.md](docs/attack-simulation-plan.md) for the
full simulation procedure and run-log template.
