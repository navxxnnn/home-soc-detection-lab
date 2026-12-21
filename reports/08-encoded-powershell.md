# IR-08: Encoded PowerShell detection replay

## Scope and evidence

This is an offline replay of two **synthetic** Sysmon process-creation events.
No PowerShell command was executed. No live SIEM or endpoint telemetry was
connected, so this does not establish a production or live-lab alert.

- [Sigma rule](../rules/sigma/win_powershell_encoded_command.yml) ·
  [ATT&CK T1059.001](https://attack.mitre.org/techniques/T1059/001/)
- [Input events](../evidence/encoded-powershell/events.jsonl)
- [Zircolite alert output](../evidence/encoded-powershell/alerts.json)

## Observation

Zircolite 4.11.0 processed two events with the repository rule and the `sysmon`
and `windows-logsources` pipelines. It returned one medium-level match for
**Suspicious PowerShell Encoded Command**. The matching event used
`-EncodedCommand [REDACTED]`; the benign event used `-File` and did not match.
The alert JSON is the output of the replay, including the generated SQL and
matched event.

## Reproduce

From the repository root, using Python 3.12 or newer, install the pinned
[Zircolite source](https://github.com/wagga40/Zircolite/tree/b5e15df09eb0e1eb9d812b36a11a8ecef97817e3)
in a separate environment. The following commands are for macOS/Linux:

```bash
git clone https://github.com/wagga40/Zircolite.git ../Zircolite
git -C ../Zircolite checkout b5e15df09eb0e1eb9d812b36a11a8ecef97817e3
python3.12 -m venv ../soc-replay-env
../soc-replay-env/bin/python -m pip install ../Zircolite
mkdir -p ../soc-replay-output
../soc-replay-env/bin/python ../Zircolite/zircolite.py \
  --events evidence/encoded-powershell/events.jsonl --jsonl \
  --ruleset rules/sigma/win_powershell_encoded_command.yml \
  --pipeline sysmon --pipeline windows-logsources \
  --outfile ../soc-replay-output/alerts.json --logfile ../soc-replay-output/run.log
```

On Windows, use `..\soc-replay-env\Scripts\python.exe` and PowerShell line
continuations, or place the command on one line.

## Lessons learned

- The image and command-line selections must both match. A PowerShell process
  alone is insufficient for this rule.
- The rule matches switch text; it does not validate the encoded argument or
  establish malicious intent. This replay deliberately redacts the argument.
- Approved administration can use encoded commands. Review the parent process,
  user and change history before escalating, and validate the rule against
  actual SIEM field mappings before relying on it.
- The next step is to ingest a controlled event into the lab SIEM and attach
  its alert ID and a sanitized capture here.
