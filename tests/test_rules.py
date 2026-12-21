"""Structural validation for the Suricata and Sigma detections in this repo.

These tests run without Suricata or a SIEM: they lint the Suricata rules,
validate the Sigma rule schema and condition references, and make sure every
ATT&CK technique used by a detection is documented in mitre-mapping.md.
"""
from __future__ import annotations

import fnmatch
import re
import uuid
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SIGMA_DIR = ROOT / "rules" / "sigma"
SURICATA_RULES = ROOT / "rules" / "suricata" / "local.rules"
MITRE_MAPPING = ROOT / "mitre-mapping.md"

REQUIRED_SIGMA_KEYS = {
    "title", "id", "status", "description", "author", "tags",
    "logsource", "detection", "falsepositives", "level",
}
VALID_SIGMA_LEVELS = {"informational", "low", "medium", "high", "critical"}
VALID_SIGMA_STATUS = {"stable", "test", "experimental", "deprecated", "unsupported"}
SIGMA_ATTACK_TAG = re.compile(r"^attack\.t\d{4}(?:\.\d{3})?$")
SIGMA_ATTACK_TECHNIQUE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")
CONDITION_KEYWORDS = {"all", "of", "and", "or", "not", "them", "1"}

SURICATA_RULE = re.compile(
    r"^(?P<action>alert|drop|reject|pass)\s+"
    r"(?P<proto>[a-z0-9]+)\s+"
    r"(?P<src>\S+)\s+(?P<sport>\S+)\s+->\s+(?P<dst>\S+)\s+(?P<dport>\S+)\s+"
    r"\((?P<options>.+)\)\s*$"
)
SURICATA_OPTION_CHECKS = {
    "msg": re.compile(r'\bmsg:"[^"]+"'),
    "sid": re.compile(r"\bsid:\d+\s*;"),
    "rev": re.compile(r"\brev:\d+\s*;"),
    "classtype": re.compile(r"\bclasstype:[\w-]+\s*;"),
    "mitre metadata": re.compile(r"\bmetadata:mitre_technique\s+T\d{4}(?:\.\d{3})?\s*;"),
}


def sigma_rules() -> list[Path]:
    return sorted(SIGMA_DIR.glob("*.yml"))


def load_sigma(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{path.name} is not a YAML mapping"
    return data


def suricata_rules() -> list[tuple[int, str]]:
    rules = []
    for lineno, raw in enumerate(
        SURICATA_RULES.read_text(encoding="utf-8").splitlines(), 1
    ):
        line = raw.strip()
        if line and not line.startswith("#"):
            rules.append((lineno, line))
    return rules


def test_detection_files_exist():
    assert len(suricata_rules()) == 7
    assert len(sigma_rules()) == 6


def test_sigma_rules_have_required_fields():
    for path in sigma_rules():
        rule = load_sigma(path)
        missing = REQUIRED_SIGMA_KEYS - rule.keys()
        assert not missing, f"{path.name} is missing {sorted(missing)}"
        assert str(rule["title"]).strip(), f"{path.name} has an empty title"
        uuid.UUID(str(rule["id"]))  # raises ValueError if not a UUID
        assert rule["level"] in VALID_SIGMA_LEVELS, f"{path.name} has invalid level"
        assert rule["status"] in VALID_SIGMA_STATUS, f"{path.name} has invalid status"
        assert rule["logsource"], f"{path.name} has no logsource"
        assert isinstance(rule["tags"], list) and rule["tags"], f"{path.name} has no tags"
        assert any(
            SIGMA_ATTACK_TAG.match(str(tag)) for tag in rule["tags"]
        ), f"{path.name} has no attack.tXXXX tag"


def test_sigma_rule_ids_are_unique():
    ids = [str(load_sigma(path)["id"]) for path in sigma_rules()]
    assert len(ids) == len(set(ids)), "duplicate Sigma rule IDs found"


def test_sigma_conditions_reference_defined_selections():
    for path in sigma_rules():
        detection = load_sigma(path)["detection"]
        assert isinstance(detection, dict), f"{path.name} detection is not a mapping"
        assert "condition" in detection, f"{path.name} has no condition"
        selections = {key for key in detection if key != "condition"}
        for token in re.findall(r"[A-Za-z_][A-Za-z0-9_*]*", str(detection["condition"])):
            if token in CONDITION_KEYWORDS or token in selections:
                continue
            wildcard_match = "*" in token and fnmatch.filter(selections, token)
            assert wildcard_match, (
                f"{path.name}: condition references unknown selection {token!r}"
            )


def test_suricata_rules_follow_rule_syntax():
    rules = suricata_rules()
    assert rules, "no Suricata rules found"
    for lineno, line in rules:
        match = SURICATA_RULE.match(line)
        assert match, f"local.rules:{lineno}: rule header does not parse"
        options = match.group("options")
        assert options.count('"') % 2 == 0, f"local.rules:{lineno}: unbalanced quotes"
        assert line.endswith(";)"), f"local.rules:{lineno}: options must end with ';)'"
        for label, pattern in SURICATA_OPTION_CHECKS.items():
            assert pattern.search(options), (
                f"local.rules:{lineno}: missing or malformed {label}"
            )


def test_suricata_sids_are_unique_and_in_lab_range():
    sids = []
    for lineno, line in suricata_rules():
        match = re.search(r"\bsid:(\d+)\s*;", line)
        assert match, f"local.rules:{lineno}: missing sid"
        sids.append(int(match.group(1)))
    assert len(sids) == len(set(sids)), "duplicate Suricata SIDs found"
    for sid in sids:
        assert 1000001 <= sid <= 1000099, f"sid {sid} is outside the lab range"


def test_all_attack_techniques_are_in_mitre_mapping():
    mapping = MITRE_MAPPING.read_text(encoding="utf-8")
    techniques: set[str] = set()

    for _, line in suricata_rules():
        techniques.update(
            re.findall(r"metadata:mitre_technique\s+(T\d{4}(?:\.\d{3})?)", line)
        )
    for path in sigma_rules():
        for tag in load_sigma(path)["tags"]:
            match = SIGMA_ATTACK_TECHNIQUE.match(str(tag))
            if match:
                techniques.add(match.group(1).upper())

    assert techniques, "no ATT&CK techniques found in rules"
    for technique in sorted(techniques):
        assert re.search(rf"\b{re.escape(technique)}\b", mapping), (
            f"{technique} is used by a detection but missing from mitre-mapping.md"
        )
