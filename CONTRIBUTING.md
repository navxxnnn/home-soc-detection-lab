# Contributing

Thanks for taking a look! Contributions that improve detection quality, test
coverage or documentation are welcome.

## Development setup

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python scripts/secrets_check.py
```

The dashboard runs with the standard library:

```bash
python scripts/serve_dashboard.py
```

Open http://127.0.0.1:8765. Keep the dashboard read-only and use only bundled,
sanitised sample data in the public demo. CI also checks script formatting with
Ruff 0.17.8.

## Adding a detection

1. **Map it first.** Pick the MITRE ATT&CK technique and add a row to
   [mitre-mapping.md](mitre-mapping.md) (technique ID, simulation, detection,
   data source, planned report ID).
2. **Suricata** — add the rule to `rules/suricata/local.rules` using a unique
   SID in the lab range `1000001`–`1000099`. Every rule needs `msg`, `sid`,
   `rev`, `classtype` and `metadata:mitre_technique Txxxx`.
3. **Sigma** — add `rules/sigma/<platform>_<name>.yml` with the required
   fields (`title`, `id` as a unique UUID, `status`, `description`, `author`,
   `tags` including `attack.tXXXX`, `logsource`, `detection`, `falsepositives`,
   `level`). Make sure the `condition` only references selections defined under
   `detection`.
4. **Document it** — explain the logic, false positives and tuning notes in
   [docs/detection-catalog.md](docs/detection-catalog.md).
5. **Run the checks** — `python -m pytest -q` validates rule structure, Sigma
   schema and condition references, ATT&CK mapping consistency, the beacon
   detector, and the secrets scanner. `python scripts/secrets_check.py` must
   report clean.

## Adding a simulation or report

- Follow [docs/attack-simulation-plan.md](docs/attack-simulation-plan.md) for
  capture and sanitisation.
- Write reports from [reports/TEMPLATE.md](reports/TEMPLATE.md) and follow
  [reports/README.md](reports/README.md).
- Use only lab subnets or RFC 5737 documentation ranges in committed files.

## Pull requests

- Keep changes focused and describe what was tested (unit tests, CI, or lab
  validation with evidence).
- Update [PROGRESS.md](PROGRESS.md) when a rule is validated in the lab.
- CI must succeed: pytest (including rule lint) and the secrets scan.
