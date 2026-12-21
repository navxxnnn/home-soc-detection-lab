# Security Policy

## About this repository

This is a defensive security detection repository: Suricata and Sigma rules,
plus Python tooling for beacon detection and pre-push secret scanning. The
attack simulations described in
[docs/attack-simulation-plan.md](docs/attack-simulation-plan.md) are designed
for an isolated, self-owned lab network only.

## Reporting a vulnerability

If you find a problem in a detection rule or script — for example a false
negative that lets a technique bypass a rule, a parsing bug, or a way the
secrets scanner can be evaded — please report it privately:

1. Open the repository's **Security** tab and choose **Report a vulnerability**
   (GitHub private vulnerability reporting).
2. Include the affected file, a short description, reproduction steps or
   sample input, and the impact you expect.

Please do not open a public issue for exploitable findings. Reports are
acknowledged on a best-effort basis; fixes and rule tuning will be documented
in the rule comments and, where relevant, in the detection catalog.

## Scope

- **In scope:** detection logic in `rules/`, tooling in `scripts/`, CI
  workflow, and documentation that could mislead users into unsafe lab setups.
- **Out of scope:** vulnerabilities in third-party tools referenced here
  (Suricata, Zeek, Wazuh, Elastic, Security Onion, Sigma). Report those to the
  respective projects.

## Safe use

- Run attack simulations only on VMs and networks you own, with no route to
  the internet or production systems, and revert to a clean snapshot after
  each run.
- Never commit real credentials, private keys, or real public IPs. Run
  `python scripts/secrets_check.py` before pushing.
- Security rules are provided as-is under the MIT license and should be tuned
  and tested in your own environment before production use.
