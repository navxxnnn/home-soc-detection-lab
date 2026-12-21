# PCAP samples

**Status:** The table lists planned captures. No PCAPs are included.
Endpoint events and Zeek connection logs are required for Sigma and beacon
validation respectively; a PCAP alone does not verify either.

Sanitised captures from the isolated lab belong here. Raw captures go in
`pcaps/raw/` (git-ignored). Each PCAP is paired with an investigation report
in `reports/`.

| File | Attack | Date | Size | Matching rule(s) | Report |
|------|--------|------|------|------------------|--------|
| 01-portscan.pcap | Port scan | <FILL_IN> | <FILL_IN> | Suricata sid 1000010 | IR-01 |
| 02-ssh-bruteforce.pcap | SSH brute force | <FILL_IN> | <FILL_IN> | Suricata sid 1000001, Sigma `lnx_sshd_failed_password` | IR-02 |
| 03-rdp-bruteforce.pcap | RDP brute force | <FILL_IN> | <FILL_IN> | Suricata sid 1000002, Sigma `win_failed_logon_bruteforce` | IR-04 |
| 04-dns-tunnel.pcap | DNS tunneling | <FILL_IN> | <FILL_IN> | Suricata sid 1000020, 1000021 | IR-05 |
| 05-beacon.pcap | C2 beaconing | <FILL_IN> | <FILL_IN> | `scripts/beacon_detector.py` | IR-03 |
| 06-lateral.pcap | Lateral movement | <FILL_IN> | <FILL_IN> | Sigma `win_remote_service_install`, `win_rdp_logon_from_lab_attacker` | IR-06 |
| 07-download.pcap | Payload download | <FILL_IN> | <FILL_IN> | Suricata sid 1000030, 1000031, Sigma `win_certutil_download` | IR-07 |
| 08-powershell.pcap | Encoded PowerShell | <FILL_IN> | <FILL_IN> | Sigma `win_powershell_encoded_command` | IR-08 |

## Capture procedure

```bash
# On the sensor (10.10.30.10), run before each attack:
sudo tcpdump -i eth1 -w pcaps/raw/XX-attack.pcap host 10.10.20.30

# Run the attack, stop capture with Ctrl+C, then trim to < 50 MB:
editcap -c 50000 pcaps/raw/XX-attack.pcap pcaps/XX-attack.pcap
```

## Sanitisation

Before committing, replace any real public IPs with RFC 5737 documentation
ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or lab subnets
(`10.10.10.0/24`, `10.10.20.0/24`, `10.10.30.0/24`). Run
`python scripts/secrets_check.py` to verify no secrets or public IPs remain.
