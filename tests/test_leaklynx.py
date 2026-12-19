"""Offline unit tests for LeakLynx. All secrets below are fake fixtures."""
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from leaklynx.patterns import entropy_candidates, is_placeholder, shannon_entropy
from leaklynx.report import csv_report, json_report, sarif_report, text_report
from leaklynx.scanner import ScanResult, scan_line, scan_paths
from leaklynx.style import banner, gradient, pill

FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE"[:16]
FAKE_GH = "ghp_" + "A" * 36
FAKE_STRIPE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"


def rules(line):
    return {f.rule_id for f in scan_line(line, "app.py", 1)}


def test_aws_key_detected():
    assert "aws-access-key" in rules(f'key = "{FAKE_AWS}"')


def test_github_token_detected():
    assert "github-token" in rules(f'token = "{FAKE_GH}"')


def test_stripe_key_detected():
    assert "stripe-key" in rules(f'stripe = "{FAKE_STRIPE}"')


def test_private_key_detected():
    assert "private-key" in rules("-----BEGIN RSA PRIVATE KEY-----")


def test_db_url_password_detected_and_redacted():
    found = scan_line('DB = "postgres://admin:Sup3rSecret99@db.example.com/app"', "a.py", 3)
    db = [f for f in found if f.rule_id == "db-url"]
    assert db and db[0].secret == "Sup3rSecret99"
    assert "Sup3rSecret99" not in db[0].redacted
    assert "Sup3rSecret99" not in db[0].snippet


def test_generic_assignment_detected():
    assert "generic-assignment" in rules('api_key = "a8F3kL9mQ2xZ7pR4"') or \
        "high-entropy" in rules('api_key = "a8F3kL9mQ2xZ7pR4"')


def test_placeholder_ignored():
    assert scan_line('api_key = "your_api_key_here"', "a.py", 1) == []
    assert is_placeholder("changeme123")
    assert is_placeholder("xxxxxxxxxxxx")


def test_env_reference_ignored():
    assert "generic-assignment" not in rules('api_key = os.environ["API_KEY"]')


def test_allow_marker_suppresses():
    assert scan_line(f'key = "{FAKE_AWS}"  # leaklynx:allow', "a.py", 1) == []


def test_entropy_math():
    assert shannon_entropy("aaaaaaaa") == 0
    assert shannon_entropy("aB3$xY9!qW7&") > 3


def test_entropy_candidate_and_hash_skip():
    line = 'x = "aB3dF6hJ9kL2mN5pQ8rStUvWxYz012345"'
    assert list(entropy_candidates(line))
    sha = '"' + "a" * 40 + '"'
    assert not list(entropy_candidates(sha))


def test_scan_paths_skips_binary_and_git(tmp_path=None):
    import tempfile
    root = Path(tempfile.mkdtemp())
    (root / "app.py").write_text(f'key = "{FAKE_AWS}"\n')
    (root / "img.png").write_bytes(b"\x89PNG" + FAKE_AWS.encode())
    git = root / ".git"
    git.mkdir()
    (git / "config").write_text(f'key = "{FAKE_AWS}"\n')
    result = scan_paths([str(root)])
    assert result.files_scanned == 1
    assert len(result.findings) == 1


def test_leaklynxignore(tmp_path=None):
    import tempfile
    root = Path(tempfile.mkdtemp())
    (root / ".leaklynxignore").write_text("fixtures/\n")
    fixtures = root / "fixtures"
    fixtures.mkdir()
    (fixtures / "a.py").write_text(f'key = "{FAKE_AWS}"\n')
    result = scan_paths([str(root)])
    assert result.findings == []


def test_exclude_fixture_dirs_like_ci_self_scan():
    # CI self-scan excludes tests/ and examples/ (fake-secret fixtures)
    # explicitly, so it must pass even without .leaklynxignore present,
    # while real code findings are still reported.
    import tempfile
    root = Path(tempfile.mkdtemp())
    for sub in ("tests", "examples"):
        folder = root / sub
        folder.mkdir()
        (folder / "fixture.py").write_text(f'key = "{FAKE_AWS}"\n')
    (root / "app.py").write_text("print('hello')\n")
    clean = scan_paths([str(root)], excludes=["tests/*", "examples/*"])
    assert clean.findings == []
    (root / "app.py").write_text(f'key = "{FAKE_AWS}"\n')
    flagged = scan_paths([str(root)], excludes=["tests/*", "examples/*"])
    assert [f.file for f in flagged.findings] == ["app.py"]


def test_reports():
    result = ScanResult(findings=scan_line(f'key = "{FAKE_AWS}"', "a.py", 1),
                        files_scanned=1, lines_scanned=1)
    assert FAKE_AWS not in text_report(result, color=False)
    payload = json.loads(json_report(result))
    assert payload["findings"][0]["severity"] == "critical"
    assert FAKE_AWS not in json_report(result)
    assert "critical" in csv_report(result)
    sarif = json.loads(sarif_report(result))
    assert sarif["runs"][0]["results"][0]["ruleId"] == "aws-access-key"


def test_style_plain_when_disabled():
    assert gradient("abc", enabled=False) == "abc"
    assert pill("critical", enabled=False) == "[CRITICAL]"
    assert "Muhammad Naseer" in banner(enabled=False)


def test_cli_exit_codes(tmp_path=None):
    import tempfile
    root = Path(tempfile.mkdtemp())
    (root / "app.py").write_text(f'key = "{FAKE_AWS}"\n')
    env = {"PYTHONPATH": str(Path(__file__).resolve().parents[1])}
    import os
    full_env = {**os.environ, **env}
    bad = subprocess.run([sys.executable, "-m", "leaklynx", str(root), "--no-color"],
                         capture_output=True, text=True, env=full_env)
    assert bad.returncode == 1
    assert "LEAKLYNX SUMMARY" in bad.stdout
    clean = Path(tempfile.mkdtemp())
    (clean / "ok.py").write_text("print('hello')\n")
    good = subprocess.run([sys.executable, "-m", "leaklynx", str(clean), "--no-color"],
                          capture_output=True, text=True, env=full_env)
    assert good.returncode == 0
    assert "Clean" in good.stdout


def test_baseline_roundtrip(tmp_path=None):
    import os
    import tempfile
    root = Path(tempfile.mkdtemp())
    (root / "app.py").write_text(f'key = "{FAKE_AWS}"\n')
    baseline = root / "baseline.json"
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
    subprocess.run([sys.executable, "-m", "leaklynx", str(root),
                    "--write-baseline", str(baseline)],
                   capture_output=True, text=True, env=env, check=True)
    assert FAKE_AWS not in baseline.read_text()
    proc = subprocess.run([sys.executable, "-m", "leaklynx", str(root),
                           "--baseline", str(baseline), "--no-color"],
                          capture_output=True, text=True, env=env)
    assert proc.returncode == 0
