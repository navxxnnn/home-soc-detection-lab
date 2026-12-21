# Encoded PowerShell: offline replay

**Status:** Fixture-tested. No live SIEM alert has been captured.

## Inputs and rule

The [Sigma rule](../rules/sigma/win_powershell_encoded_command.yml) matches
PowerShell process creation with an encoded-command switch (T1059.001).
The [JSONL fixture](../evidence/encoded-powershell/events.jsonl) contains one
synthetic matching Sysmon Event ID 1 and one ordinary script invocation that
should not match. The command argument is redacted; this fixture tests the
switch, not decoding or execution of a payload.

## Result

The [Zircolite output](../evidence/encoded-powershell/alerts.json) records one
match. Its matches array contains the encoded-command event; the ordinary
script event is absent. This is an offline result, not a live SIEM alert.

## Backend and field mapping

Zircolite converted Sigma using the SQLite backend and Sysmon pipeline.
The output contains the generated SQL. The pipeline requires
Channel = Microsoft-Windows-Sysmon/Operational and EventID = 1. Image and
CommandLine map to the same named JSON fields. Supply those fields in
flattened Sysmon process creation events. Windows Security 4688 is not
covered by this particular generated query.

## Reproduce

From the repository root, using Python 3.12 or newer, install the pinned
[Zircolite source](https://github.com/wagga40/Zircolite/tree/b5e15df09eb0e1eb9d812b36a11a8ecef97817e3)
in a separate environment. These commands are for macOS/Linux:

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

On Windows, use ..\soc-replay-env\Scripts\python.exe and put the replay
command on one line. Compare the count and matched event with the saved JSON.
The saved replay used Zircolite 4.11.0.

A match shows an encoded-command invocation, not malicious intent. Legitimate management
automation can use encoded commands. Review the parent process, account and
change history before escalating. No tuning decision has been validated yet.
