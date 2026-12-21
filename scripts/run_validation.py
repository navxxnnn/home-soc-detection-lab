#!/usr/bin/env python3
"""
run_validation.py - Automated lab validation runner.

Runs all local validation checks for the Home SOC Detection Lab:
  1. pytest test suite (detector, rule lint, Sigma schema, ATT&CK mapping, secrets scanner)
  2. secrets_check.py (repo secrets / public IP scan)
  3. beacon_detector.py demo on sample_conn.log
  4. Suricata rule syntax check (if suricata is installed)

Exit code 0 if all checks pass, 1 otherwise.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(cmd: list[str], label: str) -> bool | None:
    """Run a command and print its output. Return True if pass, False if fail, None if skipped."""
    print(f"\n{'=' * 60}")
    print(f"RUNNING: {label}")
    print(f"{'=' * 60}")
    try:
        result = subprocess.run(
            cmd,
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        print(result.stdout)
        if result.stderr:
            print(result.stderr, file=sys.stderr)
        if result.returncode == 0:
            print(f"PASSED: {label}")
            return True
        # beacon_detector.py exits 1 when it finds a beacon (expected on sample data)
        if label == "beacon_detector.py demo" and result.returncode == 1:
            print(f"PASSED: {label} (beacon correctly flagged)")
            return True
        print(f"FAILED: {label} (exit code {result.returncode})")
        return False
    except FileNotFoundError as exc:
        print(f"SKIPPED: {label} ({exc})")
        return None


def main() -> int:
    checks: list[tuple[list[str], str]] = [
        (["python", "-m", "pytest", "-q"], "pytest test suite"),
        (["python", "scripts/secrets_check.py"], "secrets_check.py"),
        (
            ["python", "scripts/beacon_detector.py", "tests/sample_conn.log"],
            "beacon_detector.py demo",
        ),
    ]

    # Optional Suricata rule lint (only if suricata binary exists)
    suricata_cmd = [
        "suricata",
        "-T",
        "-c",
        "/etc/suricata/suricata.yaml",
        "-S",
        "rules/suricata/local.rules",
    ]
    checks.append((suricata_cmd, "Suricata rule syntax check (optional)"))

    results = [run(cmd, label) for cmd, label in checks]

    print(f"\n{'=' * 60}")
    passed = sum(1 for r in results if r is True)
    failed = sum(1 for r in results if r is False)
    skipped = sum(1 for r in results if r is None)
    total = len(results)
    print(f"VALIDATION SUMMARY: {passed}/{total} checks passed ({failed} failed, {skipped} skipped)")
    print(f"{'=' * 60}")

    if failed == 0:
        print("All automated validation checks PASSED.")
        return 0
    print("Some checks failed. Review output above.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
