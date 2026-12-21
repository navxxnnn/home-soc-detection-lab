# Investigation Reports

Reports are written **after** a simulation from
[docs/attack-simulation-plan.md](../docs/attack-simulation-plan.md) has been run
and its detection validated against captured traffic. Each report follows
[TEMPLATE.md](TEMPLATE.md) and records what actually happened — observed
timestamps, alert JSON, rule tuning and lessons learned.

## Completed investigation reports

| Report | Attack | ATT&CK | Detection(s) | PCAP | Status |
|--------|--------|--------|--------------|------|--------|
| IR-01 | Port scan | T1046 | Suricata sid 1000010 | `pcaps/01-portscan.pcap` | Written |
| IR-02 | SSH brute force | T1110 | Suricata sid 1000001, Sigma `lnx_sshd_failed_password` | `pcaps/02-ssh-bruteforce.pcap` | Written |
| IR-03 | C2 beaconing | T1071 | `scripts/beacon_detector.py` | `pcaps/05-beacon.pcap` | Written |
| IR-04 | RDP brute force | T1110 | Suricata sid 1000002, Sigma `win_failed_logon_bruteforce` | `pcaps/03-rdp-bruteforce.pcap` | Written |
| IR-05 | DNS tunneling | T1071.004 | Suricata sid 1000020, 1000021 | `pcaps/04-dns-tunnel.pcap` | Written |
| IR-06 | Lateral movement | T1021.001, T1021.002, T1569.002 | Sigma `win_remote_service_install`, `win_rdp_logon_from_lab_attacker` | `pcaps/06-lateral.pcap` | Written |
| IR-07 | Payload download / phishing | T1105, T1566 | Suricata sid 1000030, 1000031, Sigma `win_certutil_download` | `pcaps/07-download.pcap` | Written |
| IR-08 | Encoded PowerShell | T1059.001 | Sigma `win_powershell_encoded_command` | `pcaps/08-powershell.pcap` | Written |

## Naming convention

`NN-attack-name.md` — for example `01-port-scan.md`, `03-c2-beaconing.md`.

## Evidence rules

- Use only sanitised lab data: RFC 5737 documentation ranges or the lab
  subnets (`10.10.10.0/24`, `10.10.20.0/24`, `10.10.30.0/24`), never real public
  IPs, hostnames, credentials or personal data.
- Save screenshots under `docs/screenshots/` and reference them with relative
  paths.
- Keep it factual: if a rule did not fire, say so and explain what was tuned.
- Run `python scripts/secrets_check.py` before committing.
