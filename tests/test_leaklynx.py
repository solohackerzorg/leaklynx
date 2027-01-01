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


# --- v1.1.0 regression tests (all values are fake fixtures) ---

def test_anthropic_key_not_mislabelled_as_openai():
    line = 'k = "sk-ant-api03-' + "A1b2C3d4E5f6G7h8I9j0K1l2" + '"'
    assert rules(line) == {"anthropic-key"}


def test_openai_key_still_detected():
    assert "openai-key" in rules('k = "sk-proj-' + "A1b2C3d4E5f6G7h8I9j0K1l2" + '"')


def test_encrypted_and_pgp_private_keys_detected():
    assert "private-key" in rules("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert "private-key" in rules("-----BEGIN PGP PRIVATE KEY BLOCK-----")
    assert "private-key" in rules("-----BEGIN OPENSSH PRIVATE KEY-----")


def test_quoted_key_assignments_detected():
    # JSON and Python/JS dict literals quote the key name.
    assert "generic-assignment" in rules('{"password": "Sup3rSecret99x"}')
    assert "generic-assignment" in rules("{'api_key': 'a8F3kL9mQ2xZ7pR4'}")
    assert "generic-assignment" in rules('{"client_secret": "a8F3kL9mQ2xZ7pR4"}')


def test_bearer_token_unquoted_header_detected():
    assert "bearer-token" in rules(
        "Authorization: Bearer abcDEF1234567890xyzXYZ")
    assert "bearer-token" in rules(
        '{"Authorization": "Bearer abcDEF1234567890xyzXYZ"}')


def test_snippet_never_leaks_second_secret_on_line():
    line = f'a = "{FAKE_AWS}"  b = "{FAKE_GH}"'
    found = scan_line(line, "app.py", 1)
    assert len(found) == 2
    for f in found:
        assert FAKE_AWS not in f.snippet
        assert FAKE_GH not in f.snippet
    report = text_report(ScanResult(findings=found, files_scanned=1,
                                     lines_scanned=1), color=False)
    assert FAKE_AWS not in report
    assert FAKE_GH not in report


def test_env_file_unquoted_secrets_detected():
    assert "env-secret" in {f.rule_id for f in scan_line(
        "API_KEY=a8F3kL9mQ2xZ7pR4vN6", ".env", 1)}
    assert "env-secret" in {f.rule_id for f in scan_line(
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "config/.env.production", 1)}
    assert "env-secret" in {f.rule_id for f in scan_line(
        "export DATABASE_PASSWORD=Sup3rSecret99x", "app.env", 1)}


def test_env_file_placeholders_and_references_ignored():
    for line in ("API_KEY=your_api_key_here",
                 "API_KEY=${API_KEY_FROM_VAULT}",
                 "API_KEY=$OTHER_VAR",
                 "NEXT_PUBLIC_API_KEY=a8F3kL9mQ2xZ7pR4vN6",
                 "AUTH_URL=https://example.com/login",
                 "DEBUG=true",
                 "PORT=8080"):
        assert scan_line(line, ".env", 1) == [], line


def test_env_known_format_not_double_reported():
    found = scan_line(f"AWS_ACCESS_KEY_ID={FAKE_AWS}", ".env", 1)
    assert [f.rule_id for f in found] == ["aws-access-key"]


def test_nonexistent_path_fails_loudly():
    import pytest
    with pytest.raises(FileNotFoundError):
        scan_paths(["/nonexistent-leaklynx-path-xyz"])
    from leaklynx.cli import main
    assert main(["/nonexistent-leaklynx-path-xyz", "-q", "--no-color"]) == 2


def test_overlapping_paths_scanned_once():
    import tempfile
    root = Path(tempfile.mkdtemp())
    (root / "app.py").write_text(f'key = "{FAKE_AWS}"\n')
    result = scan_paths([str(root), str(root / "app.py"), str(root)])
    assert result.files_scanned == 1
    assert len(result.findings) == 1


def test_symlinked_file_inside_tree_not_followed():
    import os
    import tempfile
    outside = Path(tempfile.mkdtemp()) / "outside.py"
    outside.write_text(f'key = "{FAKE_AWS}"\n')
    root = Path(tempfile.mkdtemp())
    try:
        os.symlink(outside, root / "link.py")
    except OSError:
        return  # platform without symlink permission
    assert scan_paths([str(root)]).findings == []
    # Naming the file explicitly still scans it: the user chose it.
    assert len(scan_paths([str(root / "link.py")]).findings) == 1


def test_exclude_applies_to_explicit_file():
    import tempfile
    root = Path(tempfile.mkdtemp())
    target = root / "app.py"
    target.write_text(f'key = "{FAKE_AWS}"\n')
    assert scan_paths([str(target)], excludes=["app.py"]).findings == []


def test_malformed_baseline_is_clean_error():
    import tempfile
    from leaklynx.cli import main
    root = Path(tempfile.mkdtemp())
    (root / "app.py").write_text("print('hi')\n")
    bad = root / "bad.json"
    bad.write_text('["not", "a", "dict"]')
    assert main([str(root), "--baseline", str(bad), "-q", "--no-color"]) == 2


def test_invalid_numeric_options_rejected():
    import pytest
    from leaklynx.cli import main
    with pytest.raises(SystemExit):
        main([".", "--max-size", "-1"])
    with pytest.raises(SystemExit):
        main([".", "--max-commits", "0", "--git-history"])


def test_csv_formula_injection_neutralised():
    found = scan_line(f'key = "{FAKE_AWS}"', "=cmd|' /C calc'!A0.py", 1)
    row = csv_report(ScanResult(findings=found)).splitlines()[1]
    assert "'=cmd" in row


def test_terminal_escapes_stripped_from_snippet_and_report():
    found = scan_line(f'key = "{FAKE_AWS}"  # \x1b[31mSPOOF', "a\x1b.py", 1)
    assert all("\x1b" not in f.snippet for f in found)
    report = text_report(ScanResult(findings=found), color=False)
    assert "\x1b" not in report


def test_diff_added_line_starting_with_plus_plus_scanned():
    from leaklynx.scanner import _scan_diff
    diff = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -0,0 +1 @@\n"
        f'++key = "{FAKE_AWS}"\n'
    )
    result = _scan_diff(diff, "staged")
    assert [f.rule_id for f in result.findings] == ["aws-access-key"]
    assert result.findings[0].line == 1


def test_hook_install_respects_core_hooks_path():
    import tempfile
    from leaklynx.scanner import _git, install_pre_commit_hook
    root = Path(tempfile.mkdtemp())
    _git(["init", "-q"], str(root))
    hooks = root / "custom-hooks"
    _git(["config", "core.hooksPath", str(hooks)], str(root))
    if _git(["rev-parse", "--git-path", "hooks"], str(root)).strip() != str(hooks):
        import pytest
        pytest.skip("git hooksPath is overridden by this environment")
    hook = install_pre_commit_hook(str(root))
    assert hook == hooks / "pre-commit"
    assert hook.is_file()


# --- v2.0.0 Secret Leak Guard additions (fake fixtures only) ---

def test_new_provider_rules_detected():
    cases = {
        "shopify-token": 't = "shpat_' + "a1B2" * 8 + '"',
        "digitalocean-token": 't = "dop_v1_' + "0123456789abcdef" * 4 + '"',
        "linear-key": 't = "lin_api_' + "A" * 40 + '"',
        "vault-token": 't = "hvs.' + "Ab3dEf6h" * 3 + '"',
        "doppler-token": 't = "dp.st.' + "Ab3dEf6h" * 3 + '"',
        "supabase-key": 't = "sbp_' + "0123456789abcdef" * 2 + "01234567" + '"',
        "openrouter-key": 't = "sk-or-v1-' + "0123456789abcdef" * 4 + '"',
        "square-token": 't = "sq0atp-' + "Ab3dEf6h" * 3 + '"',
    }
    for rule_id, line in cases.items():
        assert rule_id in rules(line), rule_id


def test_openrouter_not_mislabelled_openai():
    line = 't = "sk-or-v1-' + "0123456789abcdef" * 4 + '"'
    assert "openai-key" not in rules(line)


def test_age_secret_key_detected():
    line = 'k = "AGE-SECRET-KEY-1' + "Q" * 58 + '"'
    assert "age-secret-key" in rules(line)


def test_cloudflare_token_needs_context():
    value = "A" * 40
    assert "cloudflare-token" in rules(f'cloudflare_token = "{value}"')
    assert "cloudflare-token" not in rules(f'other = "{value}"')


def test_entropy_threshold_tunable():
    line = 'x = "a8F3kL9mQ2xZ7pR4wT6y"'
    strict = {f.rule_id for f in scan_line(line, "a.py", 1,
                                           entropy_threshold=7.9)}
    assert "high-entropy" not in strict


def test_github_annotations_redacted_and_escaped():
    from leaklynx.report import github_annotations
    from leaklynx.scanner import Finding, ScanResult
    result = ScanResult(findings=[Finding(
        rule_id="aws-access-key", rule_name="AWS access key ID",
        severity="critical", file="weird,name:1.py", line=3,
        secret=FAKE_AWS, description="AWS access key ID.")])
    out = github_annotations(result)
    assert out.startswith("::error file=weird%2Cname%3A1.py,line=3,")
    assert FAKE_AWS not in out


def test_markdown_summary_redacted():
    from leaklynx.report import markdown_summary
    from leaklynx.scanner import Finding, ScanResult
    result = ScanResult(files_scanned=2, findings=[Finding(
        rule_id="aws-access-key", rule_name="AWS access key ID",
        severity="critical", file="a|b.py", line=1,
        secret=FAKE_AWS, description="AWS access key ID.")])
    out = markdown_summary(result)
    assert "Secret Leak Guard" in out and FAKE_AWS not in out
    assert "a\\|b.py" in out


def test_action_and_precommit_files_exist():
    root = Path(__file__).resolve().parents[1]
    action = (root / "action.yml").read_text()
    assert "Secret Leak Guard" in action
    assert "upload-sarif" in action and "findings-count" in action
    hooks = (root / ".pre-commit-hooks.yaml").read_text()
    assert "id: leaklynx" in hooks and "id: leaklynx-staged" in hooks


# --- cycle 10 regression tests (fake fixtures only) ---

def test_config_file_unquoted_secrets_detected():
    # AWS credentials files, INI and YAML hold unquoted values that the
    # quoted-string generic rule cannot see.
    assert "config-secret" in {f.rule_id for f in scan_line(
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "credentials", 1)}
    assert "config-secret" in {f.rule_id for f in scan_line(
        "api_key = a8F3kL9mQ2xZ7pR4vN6", "settings.ini", 1)}
    found = scan_line("password: Sup3rSecret99x # rotate me",
                      "config.yaml", 1)
    assert [f.secret for f in found if f.rule_id == "config-secret"] == \
        ["Sup3rSecret99x"]


def test_config_file_references_and_placeholders_ignored():
    for line, name in (
            ("token: ${{ secrets.MY_TOKEN }}", "ci.yml"),
            ("password: ${DB_PASSWORD}", "config.yaml"),
            ("api_key: your_api_key_here", "config.yaml"),
            ("password: true", "config.yaml"),
            ("# password: Sup3rSecret99x", "config.yaml"),
            ("password = Sup3rSecret99x", "app.py"),
            ('authors = [{ name = "Muhammad Naseer" }]', "pyproject.toml"),
            ("secretName: tls-secret-name", "ingress.yaml"),
            ("api_key_id: abcdef123456", "config.yaml")):
        assert "config-secret" not in {f.rule_id for f in
                                       scan_line(line, name, 1)}, line


def test_utf16_and_utf32_files_scanned():
    import tempfile
    root = Path(tempfile.mkdtemp())
    (root / "win.ini").write_bytes(
        f'key = "{FAKE_AWS}"\n'.encode("utf-16"))
    (root / "wide.txt").write_bytes(
        f'key = "{FAKE_GH}"\n'.encode("utf-32"))
    result = scan_paths([str(root)])
    assert result.files_scanned == 2
    assert {f.rule_id for f in result.findings} == \
        {"aws-access-key", "github-token"}


def test_secret_in_very_long_line_found_once():
    line = "x" * 200_000 + f' key = "{FAKE_AWS}" ' + "y" * 200_000
    found = [f for f in scan_line(line, "bundle.min.js", 1)
             if f.rule_id == "aws-access-key"]
    assert len(found) == 1
    assert FAKE_AWS not in found[0].snippet


def test_report_escapes_control_and_markdown_and_csv():
    from leaklynx.report import markdown_summary
    from leaklynx.scanner import Finding
    evil = Finding(rule_id="config-secret", rule_name="Config secret",
                   severity="high", file="a`b|c.py", line=1,
                   secret="\x1b[31mSup3r|Secret`99",
                   description="x")
    result = ScanResult(findings=[evil], files_scanned=1)
    assert "\x1b" not in text_report(result, color=False)
    md = markdown_summary(result)
    assert "a'b\\|c.py" in md
    assert "\x1b" not in md and "|Secret" not in md
    spaced = Finding(rule_id="aws-access-key", rule_name="AWS",
                     severity="critical", file="  =cmd.py", line=1,
                     secret=FAKE_AWS, description="x")
    assert "'  =cmd" in csv_report(ScanResult(findings=[spaced]))


def test_sarif_uri_is_percent_encoded():
    from leaklynx.scanner import Finding
    result = ScanResult(findings=[Finding(
        rule_id="aws-access-key", rule_name="AWS access key ID",
        severity="critical", file="my dir\\a#b.py", line=1,
        secret=FAKE_AWS, description="x")])
    uri = json.loads(sarif_report(result))["runs"][0]["results"][0][
        "locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "my%20dir/a%23b.py"


def test_non_finite_max_size_rejected():
    import pytest
    from leaklynx.cli import main
    for value in ("nan", "inf", "-inf"):
        with pytest.raises(SystemExit):
            main([".", "--max-size", value])


def test_json_stdout_stays_machine_readable_with_annotations(capsys=None):
    import tempfile
    from leaklynx.cli import main
    root = Path(tempfile.mkdtemp())
    (root / "app.py").write_text(f'key = "{FAKE_AWS}"\n')
    import contextlib
    import io
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main([str(root), "-q", "--no-color", "--format", "json",
                     "--annotations"])
    assert code == 1
    assert json.loads(out.getvalue())["findings"]
    assert "::error" in err.getvalue()


def test_diff_quoted_and_spaced_paths():
    from leaklynx.scanner import _scan_diff
    diff = (
        "diff --git \"a/caf\\303\\251.py\" \"b/caf\\303\\251.py\"\n"
        "--- \"a/caf\\303\\251.py\"\n"
        "+++ \"b/caf\\303\\251.py\"\n"
        "@@ -0,0 +1 @@\n"
        f'+key = "{FAKE_AWS}"\n'
        "diff --git a/my file.py b/my file.py\n"
        "--- a/my file.py\n"
        "+++ b/my file.py\n"
        "@@ -0,0 +1 @@\n"
        f'+key = "{FAKE_GH}"\n'
    )
    result = _scan_diff(diff, "staged")
    assert [f.file for f in result.findings] == ["café.py", "my file.py"]
    assert result.files_scanned == 2


def test_action_summary_and_annotations_run_once():
    root = Path(__file__).resolve().parents[1]
    action = (root / "action.yml").read_text()
    # The action scans three times (human, JSON, SARIF); the step
    # summary and annotations must only be emitted by the human run,
    # otherwise the summary table is appended three times.
    assert action.count("--github-summary") == 1
    assert action.count("--annotations") == 1
    assert "human_args" in action


# --- v2.2.0 regression tests (fake fixtures only) ---

def test_prefixed_secret_keys_detected():
    for line in ('my_api_key = "a8F3kL9mQ2xZ7pR4"',
                 'db_password = "Sup3rSecret99x"',
                 'app_secret = "a8F3kL9mQ2xZ7pR4"',
                 'jwt_secret = "a8F3kL9mQ2xZ7pR4"',
                 'refresh_token = "a8F3kL9mQ2xZ7pR4"'):
        assert "generic-assignment" in rules(line), line
    found = scan_line('db_password: "Sup3rSecret99x"', "config.yaml", 1)
    assert "generic-assignment" in {f.rule_id for f in found}
    for line in ('password_hash = "Sup3rSecret99x"',
                 'api_key_id = "a8F3kL9mQ2xZ7pR4"',
                 'tokenizer = "Sup3rSecret99x"',
                 'secretary = "Sup3rSecret99x"'):
        assert "generic-assignment" not in rules(line), line


def test_placeholder_prefix_needs_boundary():
    for value in ("testing12345", "testament9!x", "examplesecret99",
                  "insertionkey42", "noneShallPass99"):
        assert not is_placeholder(value), value
    for value in ("test_password_1", "your_api_key_here", "changeme123",
                  "password123", "example_key_1"):
        assert is_placeholder(value), value
    assert "generic-assignment" in rules('password = "testing12345"')


def test_env_and_config_key_vocabulary():
    for line in ("PASSWD=Sup3rSecret99x", "PASSPHRASE=Sup3rSecret99x",
                 "DB_PASS=Sup3rSecret99x", "my.api-key=a8F3kL9mQ2xZ7pR4"):
        assert "env-secret" in {f.rule_id for f in
                                scan_line(line, ".env", 1)}, line
    assert scan_line("PASSPORT_NUMBER=Sup3rSecret99x", ".env", 1) == []
    for line, name in (("passphrase: Sup3rSecret99x", "config.yaml"),
                       ("passwd = Sup3rSecret99x", "settings.ini"),
                       ("signingkey: a8F3kL9mQ2xZ7pR4", "config.yaml"),
                       ("privatekey: a8F3kL9mQ2xZ7pR4", "config.yaml")):
        assert "config-secret" in {f.rule_id for f in
                                   scan_line(line, name, 1)}, line


def test_snippet_never_leaks_uncaptured_tail():
    token = "abcDEF1234567890+/xyzXYZ=="
    found = scan_line(f"Authorization: Bearer {token}", "a.py", 1)
    bearer = [f for f in found if f.rule_id == "bearer-token"]
    assert bearer and bearer[0].secret == token
    assert token not in bearer[0].snippet
    assert "xyzXYZ" not in bearer[0].snippet
    two = scan_line(
        'a="postgres://u:Passw0rd99@h1.example/db" '
        'b="mysql://u:OtherPass99@h2.example/db"', "a.py", 1)
    assert len([f for f in two if f.rule_id == "db-url"]) == 2
    for f in two:
        assert "Passw0rd99" not in f.snippet
        assert "OtherPass99" not in f.snippet


def test_short_secret_redaction_reveals_nothing():
    from leaklynx.scanner import Finding
    short = Finding(rule_id="db-url", rule_name="DB", severity="critical",
                    file="a.py", line=1, secret="abc", description="x")
    assert "ab" not in short.redacted and "abc" not in short.redacted
    eight = Finding(rule_id="db-url", rule_name="DB", severity="critical",
                    file="a.py", line=1, secret="abcd1234", description="x")
    assert "abcd" not in eight.redacted


def test_fifo_does_not_hang_tree_scan():
    import os
    import tempfile
    import pytest
    if not hasattr(os, "mkfifo"):
        pytest.skip("mkfifo unavailable")
    root = Path(tempfile.mkdtemp())
    (root / "app.py").write_text(f'key = "{FAKE_AWS}"\n')
    os.mkfifo(root / "pipe")
    result = scan_paths([str(root)])
    assert len(result.findings) == 1
    with pytest.raises((OSError, RuntimeError), match="regular"):
        scan_paths([str(root / "pipe")])


def test_tiny_max_size_rejected_not_false_clean():
    import pytest
    from leaklynx.cli import main
    with pytest.raises(SystemExit):
        main([".", "--max-size", "0.0000001"])


def test_exclude_applies_to_diff_scan():
    from leaklynx.scanner import _scan_diff
    diff = (
        "diff --git a/tests/fixture.py b/tests/fixture.py\n"
        "--- a/tests/fixture.py\n"
        "+++ b/tests/fixture.py\n"
        "@@ -0,0 +1 @@\n"
        f'+key = "{FAKE_AWS}"\n'
    )
    assert _scan_diff(diff, "staged").findings
    assert _scan_diff(diff, "staged", excludes=["tests/*"]).findings == []


def test_hook_installer_preserves_combined_hook_and_uses_python3():
    import tempfile
    import pytest
    from leaklynx.scanner import _git, install_pre_commit_hook
    root = Path(tempfile.mkdtemp())
    _git(["init", "-q"], str(root))
    hooks = root / "custom-hooks"
    _git(["config", "core.hooksPath", str(hooks)], str(root))
    if _git(["rev-parse", "--git-path", "hooks"], str(root)).strip() != str(hooks):
        pytest.skip("git hooksPath is overridden by this environment")
    hooks.mkdir(parents=True, exist_ok=True)
    combined = "#!/bin/sh\n# run leaklynx plus lint\necho lint\n"
    (hooks / "pre-commit").write_text(combined)
    with pytest.raises(RuntimeError, match="Merge"):
        install_pre_commit_hook(str(root))
    assert (hooks / "pre-commit").read_text() == combined
    (hooks / "pre-commit").unlink()
    hook = install_pre_commit_hook(str(root))
    script = hook.read_text()
    assert "command -v leaklynx" in script
    assert "python3 -m leaklynx" in script
    assert "\npython -m leaklynx" not in script
    # Reinstalling over our own hook is fine.
    assert install_pre_commit_hook(str(root)) == hook


def test_no_color_presence_and_term_dumb_disable_colour():
    import os
    from unittest import mock
    from leaklynx import style
    fake_sys = mock.Mock()
    fake_sys.stdout.isatty.return_value = True
    with mock.patch.object(style, "sys", fake_sys):
        with mock.patch.dict(os.environ, {"NO_COLOR": ""}, clear=True):
            assert style.colors_enabled() is False
        with mock.patch.dict(os.environ, {"TERM": "dumb"}, clear=True):
            assert style.colors_enabled() is False
        with mock.patch.dict(os.environ, {"TERM": "xterm"}, clear=True):
            assert style.colors_enabled() is True


def test_report_escaping_residuals():
    from leaklynx.report import markdown_summary
    from leaklynx.scanner import Finding
    evil = Finding(rule_id="env-secret", rule_name="Secret in .env file",
                   severity="high", file="a\x1b`b|c.py", line=1,
                   secret="Sup3rSecret99x", description="x")
    result = ScanResult(findings=[evil], files_scanned=1)
    assert "\x1b" not in csv_report(result)
    sarif = json.loads(sarif_report(result))
    name = sarif["runs"][0]["tool"]["driver"]["rules"][0]["name"]
    assert name == "Secretinenvfile"
    md = markdown_summary(result)
    assert "a?'b\\|c.py" in md
    win = Finding(rule_id="aws-access-key", rule_name="AWS access key ID",
                  severity="critical", file="C:\\repo\\a.py", line=1,
                  secret=FAKE_AWS, description="x")
    uri = json.loads(sarif_report(ScanResult(findings=[win])))["runs"][0][
        "results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"]["uri"]
    assert uri == "repo/a.py"


def test_new_provider_rules_and_tls_db_schemes():
    cases = {
        "stripe-webhook-secret": 't = "' + "whsec_" + "A1b2C3d4E5f6G7h8" + '"',
        "google-oauth-secret": 't = "' + "GOCSPX-" + "A1b2C3d4E5f6G7h8I9j0" + '"',
        "slack-app-token": 't = "' + "xapp-" + "1-A0123-4567890-abcdef" + '"',
        "putty-private-key": "PuTTY-User-Key-File-2: ssh-rsa",
    }
    for rule_id, line in cases.items():
        assert rule_id in rules(line), rule_id
    for scheme in ("rediss", "amqps", "mariadb", "cockroachdb"):
        line = f'DB = "{scheme}://admin:Sup3rSecret99@db.example.com/app"'
        assert "db-url" in rules(line), scheme


def test_version_and_rule_count():
    import leaklynx
    from leaklynx.patterns import RULES
    assert leaklynx.__version__ == "2.2.0"
    root = Path(__file__).resolve().parents[1]
    assert 'version = "2.2.0"' in (root / "pyproject.toml").read_text()
    assert len(RULES) + 3 == 43


def _run_cli(args, stdin_bytes=b""):
    import os
    env = {**os.environ,
           "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
    return subprocess.run(
        [sys.executable, "-m", "leaklynx", *args], input=stdin_bytes,
        capture_output=True, env=env)


def test_stdin_scanning():
    bad = _run_cli(["--stdin", "--format", "json"],
                   f'key = "{FAKE_AWS}"\n'.encode())
    assert bad.returncode == 1
    payload = json.loads(bad.stdout.decode())
    assert payload["findings"][0]["file"] == "stdin.txt"
    assert payload["findings"][0]["source"] == "stdin"
    assert FAKE_AWS.encode() not in bad.stdout
    clean = _run_cli(["--stdin"], b"print('hello')\n")
    assert clean.returncode == 0 and b"Clean" in clean.stdout
    env = _run_cli(["--stdin", "--stdin-filename", ".env", "--format", "json"],
                   b"API_KEY=a8F3kL9mQ2xZ7pR4vN6\n")
    assert env.returncode == 1
    assert json.loads(env.stdout.decode())["findings"][0]["rule"] == "env-secret"
    both = _run_cli(["--stdin", "."], b"print('hello')\n")
    assert both.returncode == 2
    binary = _run_cli(["--stdin"], b"\x00\x01\x02\x03binary")
    assert binary.returncode == 2
    oversize = _run_cli(["--stdin", "--max-size", "0.00001"],
                        b"x" * 100)
    assert oversize.returncode == 2


def test_output_inside_scanned_tree_not_rescanned():
    import tempfile
    from leaklynx.cli import main
    root = Path(tempfile.mkdtemp())
    (root / "app.py").write_text(f'key = "{FAKE_AWS}"\n')
    report = root / "report.json"
    for _ in range(2):
        code = main([str(root), "-q", "--no-color", "--format", "json",
                     "--show-secrets", "--output", str(report)])
        assert code == 1
        payload = json.loads(report.read_text())
        assert len(payload["findings"]) == 1


def test_write_baseline_with_min_severity_warns(capsys=None):
    import contextlib
    import io
    import tempfile
    from leaklynx.cli import main
    root = Path(tempfile.mkdtemp())
    (root / "app.py").write_text(f'key = "{FAKE_AWS}"\n')
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        code = main([str(root), "-q", "--no-color",
                     "--min-severity", "critical",
                     "--write-baseline", str(root / "baseline.json")])
    assert code == 0
    assert "partial" in err.getvalue().lower()
