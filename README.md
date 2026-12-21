# Home SOC Detection Lab

[![CI](https://github.com/navxxnnn/home-soc-detection-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/navxxnnn/home-soc-detection-lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org)
[![Detections: Suricata + Sigma](https://img.shields.io/badge/detections-Suricata%20%2B%20Sigma-informational)](#detections)
[![Tests: 25 passing](https://img.shields.io/badge/tests-25%20passing-brightgreen)](tests/)

A segmented home SOC lab for practising the full SOC analyst workflow: build the
network, simulate attacks, detect them with custom **Suricata** and **Sigma**
rules plus a **Python beaconing detector**, and document each investigation.

> **Status:** Detection tooling is implemented. CI checks rule structure and
> runs unit tests. Evidence status is tracked below and in [PROGRESS.md](PROGRESS.md).

## Detection walkthrough: Encoded PowerShell

The [Encoded PowerShell Sigma rule](rules/sigma/win_powershell_encoded_command.yml)
maps to [ATT&CK T1059.001](https://attack.mitre.org/techniques/T1059/001/).
It matches a PowerShell image and an encoded-command switch in the command line.

**[Matching event](evidence/encoded-powershell/events.jsonl#L1)** — synthetic Sysmon process creation, with the argument redacted:

```json
{"EventID":1,"Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","CommandLine":"powershell.exe -NoProfile -EncodedCommand [REDACTED]"}
```

**Generated alert** — the actual [Zircolite replay output](evidence/encoded-powershell/alerts.json)
for that event included:

```json
{"title":"Suspicious PowerShell Encoded Command","rule_level":"medium","tags":["attack.execution","attack.t1059.001"],"count":1}
```

This is an **offline detection replay**, not a live SIEM alert. The
[replay report](reports/08-encoded-powershell.md) records the tool, inputs and
reproduction steps. A live SIEM capture remains to be collected.

**Backend and mapping:** Zircolite uses the Sigma SQLite backend and Sysmon
pipeline. The fixture supplies Sysmon Event ID 1 with the Sysmon Operational
channel; Sigma Image and CommandLine map to the JSON Image and CommandLine
columns. The generated SQL and matching row are in the alert JSON. See the
[matching and non-matching fixtures](evidence/encoded-powershell/events.jsonl).
A match shows an encoded-command invocation, not malicious intent.

**[Benign comparison](evidence/encoded-powershell/events.jsonl#L2)** — this event lacks an encoded-command switch and did not
match in the replay:

```json
{"EventID":1,"Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","CommandLine":"powershell.exe -NoProfile -File C:\\Lab\\inventory.ps1"}
```

**Limitation:** Legitimate administration tools can also use encoded commands.
Review the parent process, account and change history before escalating.

---

## What this project demonstrates

| SOC / engineering skill | Where to see it |
|-------------------------|-----------------|
| Network and host detection engineering | 7 Suricata rules ([rules/suricata/local.rules](rules/suricata/local.rules)), 6 Sigma rules ([rules/sigma/](rules/sigma)) |
| MITRE ATT&CK mapping | [mitre-mapping.md](mitre-mapping.md) — technique → simulation → rule → data source → report |
| Detection rationale and tuning | [docs/detection-catalog.md](docs/detection-catalog.md) — logic, false positives and tuning notes for every rule |
| Security automation in Python | [beacon_detector.py](scripts/beacon_detector.py) (C2 beacon scoring), [secrets_check.py](scripts/secrets_check.py) (pre-push secrets / public-IP scanner) |
| Testing and CI | pytest suite in [tests/](tests), GitHub Actions workflow ([.github/workflows/ci.yml](.github/workflows/ci.yml)) — unit tests, Sigma schema checks, Suricata rule lint, ATT&CK cross-check, secrets scanner tests and repo secrets scan |
| Lab design and documentation | [docs/setup.md](docs/setup.md), [docs/attack-simulation-plan.md](docs/attack-simulation-plan.md), [reports/TEMPLATE.md](reports/TEMPLATE.md) |

---

## Architecture

Proposed topology; the deployed stack has not been verified. See the
[setup guide](docs/setup.md) for evidence and ingestion checks.

```mermaid
flowchart LR
    subgraph ATK["Attacker network 10.10.10.0/24"]
        KALI["Kali Linux 10.10.10.10"]
    end

    FW["pfSense / OPNsense"]

    subgraph VIC["Victim network 10.10.20.0/24"]
        WIN["Windows victim + Sysmon 10.10.20.20"]
        LIN["Ubuntu server victim 10.10.20.30"]
    end

    subgraph MON["Monitoring network 10.10.30.0/24"]
        SO["Zeek + Suricata sensor 10.10.30.10"]
        SIEM["Wazuh / Elastic SIEM 10.10.30.20"]
    end

    KALI --> FW
    FW --> WIN
    FW --> LIN
    FW -.->|SPAN port mirror| SO
    SO -->|eve.json and Zeek logs| SIEM
    WIN -.->|Wazuh agent| SIEM
    LIN -.->|Wazuh agent| SIEM
```

**Tools:** Suricata · Zeek · Security Onion (or Wazuh + Elastic) · pfSense / OPNsense · Kali Linux · Atomic Red Team · Python

---

## Try it in 2 minutes

### Browser dashboard

From the repository root, start the read-only Signal Desk dashboard:

```bash
python scripts/serve_dashboard.py
```

Open [http://127.0.0.1:8765](http://127.0.0.1:8765). The dashboard uses the
bundled synthetic log, runs entirely on your machine, and needs no extra
packages. Adjust the score threshold or allowed destinations, inspect a flow,
and browse the rule inventory. Use `--port` to choose another local port.

### Command line

No VMs required — the Python tooling runs against the bundled Zeek `conn.log` sample:

```bash
pip install -r requirements.txt
python -m pytest -q
python scripts/beacon_detector.py tests/sample_conn.log
python scripts/secrets_check.py
```

The sample is expected to make the detector exit with code `1` because it
contains a flagged flow. Use `--json` to inspect structured results:

```bash
python scripts/beacon_detector.py tests/sample_conn.log --json
```

`beacon_detector.py` on the included sample flags the simulated C2 beacon and
separates it from background HTTP noise:

```text
SRC             DST               PORT  CONNS  INTERVAL  SCORE
10.10.20.20     10.10.10.10        443     80     58.7s  0.938
```

**[Demo →](demo.html)** — Open `demo.html` in any browser to see the detector
output without installing anything.

How the detector works: for every `(src, dst, dport)` flow it measures interval
regularity (jitter-tolerant, using the middle 80% of gaps), payload-size
regularity and connection volume, then combines them into a 0–1 score
(`0.7 × interval + 0.3 × size`). With fewer than two byte counts, only interval
regularity is used and JSON reports `size_score: null`. Exit codes are `0` for
no flags, `1` for flags, and `2` for invalid input. Use `--json` for machine-readable
output and `--allow` to ignore known-good destinations.

---

## Detections

Every detection is mapped to MITRE ATT&CK in [mitre-mapping.md](mitre-mapping.md)
and explained (logic, false positives, tuning) in
[docs/detection-catalog.md](docs/detection-catalog.md).

| Detection | Engine | ATT&CK context | Evidence status |
|---|---|---|---|
| [TCP SYN burst](rules/suricata/local.rules) | Suricata | T1046 | Draft |
| [SSH connection burst](rules/suricata/local.rules) | Suricata | T1110 (hypothesis) | Draft |
| [RDP connection burst](rules/suricata/local.rules) | Suricata | T1110 (hypothesis) | Draft |
| [DNS long-label anomaly](rules/suricata/local.rules) | Suricata | T1071.004 (hypothesis) | Draft |
| [High DNS query rate](rules/suricata/local.rules) | Suricata | T1071.004 (hypothesis) | Draft |
| [HTTP executable or script request](rules/suricata/local.rules) | Suricata | T1105 (hypothesis) | Draft |
| [HTTP PE header response](rules/suricata/local.rules) | Suricata | T1105 (hypothesis) | Draft |
| [Encoded PowerShell](rules/sigma/win_powershell_encoded_command.yml) | Sigma | T1059.001 | Fixture-tested: [replay](reports/08-encoded-powershell.md) |
| [Windows failed logons](rules/sigma/win_failed_logon_bruteforce.yml) | Sigma | T1110 | Draft |
| [Linux SSH failed password](rules/sigma/lnx_sshd_failed_password.yml) | Sigma | T1110 | Draft |
| [RDP logon from attacker subnet](rules/sigma/win_rdp_logon_from_lab_attacker.yml) | Sigma | T1021.001 | Draft |
| [Remote service install](rules/sigma/win_remote_service_install.yml) | Sigma | T1021.002 / T1569.002 | Draft |
| [Certutil download](rules/sigma/win_certutil_download.yml) | Sigma | T1105 | Draft |
| [Beacon scoring](scripts/beacon_detector.py) | Python | T1071 (hypothesis) | Fixture-tested: [sample](tests/sample_conn.log), [tests](tests/test_beacon_detector.py) |

**Status:** Draft = rule exists; CI structural checks do not prove a match. Fixture-tested = a recorded offline fixture or sample exercise. SIEM-verified = an alert captured from the configured SIEM with its source event and mapping. No rule is currently SIEM-verified. Suricata needs PCAP replay, Sigma needs endpoint events, and the beacon detector needs Zeek connection logs. See [progress](PROGRESS.md) and [detection logic](docs/detection-catalog.md).

Connection bursts do not establish authentication failures. DNS anomalies do not establish tunneling or C2. HTTP file requests or PE headers do not establish phishing or malicious intent.

---

## Repository layout

```text
home-soc-detection-lab/
├── .github/workflows/ci.yml       # pytest + secrets scan on every push / PR
├── docs/
│   ├── setup.md                   # VM sizing, IP plan, build order, offline testing
│   ├── attack-simulation-plan.md  # 8 lab simulations with run log
│   └── detection-catalog.md       # Rule-by-rule logic, false positives, tuning
├── rules/
│   ├── suricata/local.rules       # 7 custom rules (SID 1000001–1000031)
│   └── sigma/                     # 6 Sigma rules (Windows + Linux)
├── scripts/
│   ├── serve_dashboard.py          # Local read-only dashboard server
│   ├── beacon_detector.py         # C2 beaconing detector for Zeek conn.log
│   └── secrets_check.py           # Pre-push secrets and public-IP scanner
├── dashboard/                     # Dashboard HTML, CSS and JavaScript
├── tests/                         # pytest: detector, parsers, rules, secrets check
├── reports/
│   ├── README.md                  # Report naming and evidence policy
│   ├── TEMPLATE.md                # Investigation report template
│   ├── 01-port-scan.md            # IR-01: Port scan (T1046)
│   ├── 02-ssh-brute-force.md      # IR-02: SSH brute force (T1110)
│   ├── 03-c2-beaconing.md         # IR-03: C2 beaconing (T1071)
│   ├── 04-rdp-brute-force.md      # IR-04: RDP brute force (T1110)
│   ├── 05-dns-tunneling.md        # IR-05: DNS tunneling (T1071.004)
│   ├── 06-lateral-movement.md     # IR-06: Lateral movement (T1021.x)
│   ├── 07-download.md             # IR-07: Payload download (T1105/T1566)
│   └── 08-encoded-powershell.md   # IR-08: Encoded PowerShell (T1059.001)
├── pcaps/README.md                # PCAP handling and sanitisation policy
├── mitre-mapping.md               # ATT&CK technique → detection matrix
├── PROGRESS.md                    # Roadmap and current status
├── CONTRIBUTING.md                # How to add a detection
├── SECURITY.md                    # Vulnerability disclosure and lab safety
├── requirements.txt
└── LICENSE
```

---

## Lab build and attack simulation

1. **[docs/setup.md](docs/setup.md)** — hardware sizing, IP plan
   (`10.10.10.0/24` attacker, `10.10.20.0/24` victims, `10.10.30.0/24` monitoring),
   VM table and build order, plus offline Suricata replay commands.
2. **[docs/attack-simulation-plan.md](docs/attack-simulation-plan.md)** — 8
   controlled simulations (port scan, SSH/RDP brute force, DNS tunneling, C2
   beaconing, lateral movement, payload download, encoded PowerShell) with
   expected detections and PCAP capture procedure.
3. **Validate and document** — replay captures through Suricata, confirm Sigma
   alerts in the SIEM, save sanitised evidence in `pcaps/` and
   (screenshots are captured during the lab phase and added to `docs/screenshots/`)
   [reports/TEMPLATE.md](reports/TEMPLATE.md).

Sanitised PCAPs and investigation reports are added as each simulation is
validated. Report templates remain drafts until evidence is attached.

---

## Roadmap

See [PROGRESS.md](PROGRESS.md) for the current status of every phase: lab
design, detection engineering, Python tooling, testing/CI, and the remaining
lab build and live-traffic validation.

---

## Disclaimer

For educational and defensive use in an isolated lab only. Attack simulations
in [docs/attack-simulation-plan.md](docs/attack-simulation-plan.md) must only be
run against VMs and networks you own, with no route to the internet or
production systems. Do not run them against systems you do not have explicit
written authorisation to test.

## License

MIT. See [LICENSE](LICENSE).
