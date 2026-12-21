# Investigation Reports

Reports 01–07 are draft templates; their paths and planned captures do not
establish that a simulation ran. Report 08 documents an offline fixture replay.

| Report | Subject | Status |
|---|---|---|
| [IR-01](01-port-scan.md) | Port scan | Draft |
| [IR-02](02-ssh-brute-force.md) | SSH connection bursts and authentication failures | Draft |
| [IR-03](03-c2-beaconing.md) | Beacon scoring | Draft |
| [IR-04](04-rdp-brute-force.md) | RDP connection bursts and authentication failures | Draft |
| [IR-05](05-dns-tunneling.md) | DNS anomalies | Draft |
| [IR-06](06-lateral-movement.md) | Remote logons and service installs | Draft |
| [IR-07](07-download.md) | HTTP file transfer | Draft |
| [IR-08](08-encoded-powershell.md) | Encoded PowerShell | Fixture-tested |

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
