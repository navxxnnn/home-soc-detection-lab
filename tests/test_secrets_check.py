import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import secrets_check  # noqa: E402


def test_clean_directory_passes(tmp_path):
    (tmp_path / "notes.md").write_text(
        "Lab networks: 10.10.10.0/24, 10.10.20.0/24. Example doc range: 192.0.2.10.\n",
        encoding="utf-8",
    )
    assert secrets_check.scan(tmp_path) == []


def test_detects_password_assignment(tmp_path):
    (tmp_path / "config.txt").write_text("password = " + "hunter2\n", encoding="utf-8")
    findings = secrets_check.scan(tmp_path)
    assert any("password assignment" in f for f in findings)


def test_detects_github_token(tmp_path):
    (tmp_path / "leak.txt").write_text("ghp_" + "A" * 36 + "\n", encoding="utf-8")
    findings = secrets_check.scan(tmp_path)
    assert any("GitHub token" in f for f in findings)


def test_detects_aws_access_key(tmp_path):
    (tmp_path / "leak.txt").write_text("AKIA" + "ABCDEFGHIJKLMNOP" + "\n", encoding="utf-8")
    findings = secrets_check.scan(tmp_path)
    assert any("AWS access key" in f for f in findings)


def test_detects_private_key_block(tmp_path):
    (tmp_path / "id.txt").write_text(
        "-----BEGIN RSA " + "PRIVATE KEY-----\n", encoding="utf-8"
    )
    findings = secrets_check.scan(tmp_path)
    assert any("private key block" in f for f in findings)


def test_detects_public_ip_but_allows_private_and_documentation_ranges(tmp_path):
    (tmp_path / "leak.md").write_text("server: " + "8.8." + "8.8\n", encoding="utf-8")
    findings = secrets_check.scan(tmp_path)
    assert any("public IP" in f for f in findings)

    (tmp_path / "leak.md").write_text(
        "lab: 192.168.1.10 doc: 203.0.113.5 private: 10.10.20.30\n", encoding="utf-8"
    )
    assert secrets_check.scan(tmp_path) == []


def test_skips_pcaps_dir_and_binary_extensions(tmp_path):
    (tmp_path / "pcaps").mkdir()
    (tmp_path / "pcaps" / "notes.txt").write_text("ghp_" + "B" * 36, encoding="utf-8")
    (tmp_path / "image.png").write_text("ghp_" + "C" * 36, encoding="utf-8")
    assert secrets_check.scan(tmp_path) == []


def test_cli_exit_codes(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["secrets_check.py", str(tmp_path)])
    (tmp_path / "clean.md").write_text("all good: 10.10.10.10\n", encoding="utf-8")
    assert secrets_check.main() == 0
    assert "Clean" in capsys.readouterr().out

    (tmp_path / "leak.txt").write_text("ghp_" + "D" * 36, encoding="utf-8")
    assert secrets_check.main() == 1
    assert "potential issue" in capsys.readouterr().out
