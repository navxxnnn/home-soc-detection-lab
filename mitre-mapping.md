# MITRE ATT&CK Mapping

Every detection in this repository is mapped to MITRE ATT&CK. The ATT&CK tags
in the Sigma rules and the `metadata:mitre_technique` values in the Suricata
rules are cross-checked against this file by `tests/test_rules.py` in CI.

Report IDs are planned identifiers — investigation reports are written from
[reports/TEMPLATE.md](reports/TEMPLATE.md) as each simulation in
[docs/attack-simulation-plan.md](docs/attack-simulation-plan.md) is run and
validated (see [reports/README.md](reports/README.md)).

| Tactic | Technique | ID | Simulated with | Detection | Data source | Report |
|--------|-----------|----|----------------|-----------|-------------|--------|
| Discovery | Network Service Discovery | T1046 | Nmap | Suricata sid 1000010 | Network traffic | IR-01 |
| Credential Access | Brute Force | T1110 | Hydra (SSH) | Suricata sid 1000001, Sigma `lnx_sshd_failed_password` | Network + auth.log | IR-02 |
| Credential Access | Brute Force | T1110 | Hydra (RDP) | Suricata sid 1000002, Sigma `win_failed_logon_bruteforce` | Network + Security 4625 | IR-04 |
| Command and Control | Application Layer Protocol: DNS | T1071.004 | dnscat2 / iodine | Suricata sid 1000020, 1000021 | DNS | IR-05 |
| Command and Control | Application Layer Protocol | T1071 | Sliver / Metasploit | `scripts/beacon_detector.py` | Zeek conn.log | IR-03 |
| Lateral Movement | Remote Desktop Protocol | T1021.001 | Atomic Red Team | Sigma `win_rdp_logon_from_lab_attacker` | Security 4624 | IR-06 |
| Lateral Movement | SMB/Windows Admin Shares | T1021.002 | Atomic Red Team | Sigma `win_remote_service_install` | System 7045 | IR-06 |
| Execution | Service Execution | T1569.002 | Atomic Red Team | Sigma `win_remote_service_install` | System 7045 | IR-06 |
| Execution | PowerShell | T1059.001 | Atomic Red Team | Sigma `win_powershell_encoded_command` | Sysmon 1 / 4688 | IR-08 |
| Command and Control | Ingress Tool Transfer | T1105 | Simulated web server, certutil | Suricata sid 1000030, 1000031, Sigma `win_certutil_download` | HTTP + process creation | IR-07 |
| Initial Access | Phishing | T1566 | Simulated web server | Suricata sid 1000031 | HTTP | IR-07 |
