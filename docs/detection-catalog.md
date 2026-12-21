# Detection Catalog

Rule-by-rule reference for every detection in this repository: what it looks
for, how the logic works, known false positives and tuning notes. ATT&CK
mapping and planned report IDs are in [../mitre-mapping.md](../mitre-mapping.md).

> **Validation status:** all rules are structurally validated in CI (Suricata
> rule lint, Sigma schema and condition checks, ATT&CK cross-check). These checks do not prove live firing. Evidence status is tracked in
> [../PROGRESS.md](../PROGRESS.md).

## Suricata rules — `rules/suricata/local.rules`

Lab SID range: `1000001`–`1000099`. `HOME_NET` is set to the victim subnet
(`10.10.20.0/24`) in `suricata.yaml`.

| SID | Rule message | ATT&CK | Logic | Tuning / false positives |
|-----|--------------|--------|-------|--------------------------|
| 1000010 | LAB TCP SYN port scan | T1046 | `flow:stateless` SYN packets to `$HOME_NET`; alert when one source sends 50+ in 10 seconds (`threshold: type both, track by_src`) | Lower the count for slow scans; whitelist authorised vulnerability scanners by source IP |
| 1000001 | LAB SSH connection burst | T1110 hypothesis | New SSH connection attempts (SYN to port 22, `flow:to_server`); 5+ from one source in 60 seconds | A single client reconnecting rapidly can trip this — correlate with `auth.log` failures (Sigma `lnx_sshd_failed_password`) |
| 1000002 | LAB RDP connection burst | T1110 hypothesis | New RDP connection attempts (SYN to port 3389, `flow:to_server`); 10+ from one source in 60 seconds | Normal RDP reconnects after network blips can add a few SYNs; threshold is intentionally higher than SSH |
| 1000020 | LAB DNS long-label anomaly | T1071.004 | DNS query containing a label of 40+ `[a-z0-9-]` characters; 5+ per source in 60 seconds | Long CDN or antivirus domains can match the PCRE — tune the length or add a domain allowlist |
| 1000021 | LAB High DNS query rate from single host | T1071.004 | 200+ DNS queries from one internal host in 60 seconds | Backup agents, browsers with many tabs and some SaaS tools can generate bursts; baseline before enabling alerts |
| 1000030 | LAB HTTP request for executable or script file | T1105 | HTTP URI ending in `.exe`, `.dll`, `.scr`, `.ps1`, `.hta`, `.vbs` or `.bat` (with optional query string) | Software update endpoints and admin downloads can match — pair with file-hash or reputation checks in production |
| 1000031 | LAB PE executable downloaded over HTTP | T1105 | HTTP response file data beginning with the `MZ` header (`content:"MZ"; depth:2`) sent to `$HOME_NET` | Plain HTTP software downloads trigger this by design; it is an alert to enrich, not auto-block, outside the lab |

## Sigma rules — `rules/sigma/`

| File | Log source | ATT&CK | Logic | Level | Tuning / false positives |
|------|------------|--------|-------|-------|--------------------------|
| `win_powershell_encoded_command.yml` | Windows `process_creation` | T1059.001 | `powershell.exe` or `pwsh.exe` whose command line contains ` -enc `, ` -e `, ` -EncodedCommand ` or ` -ec ` | medium | Admin and management scripts (SCCM, Intune) — baseline parent processes and exclude known management paths |
| `win_failed_logon_bruteforce.yml` | Windows `security` | T1110 | Event ID 4625 with LogonType 3 (network) or 10 (RDP) | low | Single events are noisy; the rule description specifies the SIEM correlation — alert only when more than 10 events share one `IpAddress` within 5 minutes. Also expect mistyped passwords and expired service accounts |
| `lnx_sshd_failed_password.yml` | Linux `sshd` | T1110 | Keyword match on `Failed password`, `Invalid user` or `authentication failure` in `auth.log` | low | Correlate in the SIEM (more than 5 failures from one source IP per minute, as noted in the description); typos and stale automation accounts cause singletons |
| `win_rdp_logon_from_lab_attacker.yml` | Windows `security` | T1021.001 | Event ID 4624 with LogonType 10 and `IpAddress` in `10.10.10.0/24` | high | No legitimate RDP logons are expected from the attacker subnet in the lab; change the CIDR before reusing outside the lab |
| `win_remote_service_install.yml` | Windows `system` | T1021.002, T1569.002 | Event ID 7045 where `ImagePath` contains `\ADMIN$\`, `\Windows\Temp\`, `\Users\Public\`, `PSEXESVC`, `%COMSPEC%` or `cmd.exe /c` | high | Legitimate remote admin tools (PsExec, SCCM) can match — document approved tools and exclude by `ServiceName` |
| `win_certutil_download.yml` | Windows `process_creation` | T1105 | `certutil.exe` (or `\certutil.exe` path) with `urlcache` or `verifyctl` and `http` in the command line | high | Rare legitimate certificate administration may match — check the URL and parent process |

Sigma rules use `status: experimental` and are intended to be converted for
your SIEM with [sigma-cli](https://github.com/SigmaHQ/sigma-cli) or ingested
through Wazuh/Elastic pipelines. The `description` field of each rule records
the correlation threshold that should be applied in the SIEM where the raw
selection is broader than the alert condition.

## Python detector — `scripts/beacon_detector.py`

| Field | Detail |
|-------|--------|
| ATT&CK | T1071 — Application Layer Protocol (C2 beaconing) |
| Input | Zeek `conn.log` TSV, Zeek JSON-lines, or CSV (`ts,src,dst,dport[,bytes]`) |
| Scoring | `score = 0.7 × interval_regularity + 0.3 × size_regularity`; interval regularity uses the middle 80% of sorted gaps; with fewer than two byte counts, the score uses interval regularity alone |
| Defaults | `--min-conns 10`, `--threshold 0.8`, `--allow` for known-good destinations (NTP, update servers) |
| Output | Human-readable table, or `--json` for pipelines; exit code `1` if any flow is flagged, `0` otherwise |
| Demo result | On `tests/sample_conn.log`: `10.10.20.20 → 10.10.10.10:443`, 80 connections, median interval 58.7 s, score `0.938` |
| Tests | `tests/test_beacon_detector.py` — synthetic beacon vs. noise, min-connection filter, TSV/JSON/CSV parsers, CLI exit codes and allowlist |
