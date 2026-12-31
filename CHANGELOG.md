# Changelog

## Unreleased

### Added

- **Config file scanning:** unquoted secret values in INI, YAML, TOML,
  properties, `.npmrc` and AWS `credentials` files are now detected
  (39 checks in total), with placeholder, `${VAR}`, GitHub Actions
  `${{ secrets... }}` and vault-value filtering.
- UTF-16 and UTF-32 encoded files are decoded and scanned instead of
  being skipped as binary.

### Fixed

- GitHub Action appended the step summary three times (once per scan
  run); summary and annotations now come from the human-readable run
  only, and `entropy`/`annotations` inputs accept any letter case.
- Staged/history scans now report the real file name for non-ASCII
  paths git quotes in diffs, and added lines starting with `++ ` are
  scanned instead of being mistaken for diff headers.
- Reports escape terminal control characters in secret previews,
  backticks/pipes in Markdown summary cells, leading-space formula
  injection in CSV, and SARIF artifact URIs are percent-encoded.
- `--format json --annotations` keeps stdout valid JSON (annotations
  go to stderr), `--max-size nan/inf` is a clean error, and the
  interactive menu no longer appears for JSON or `--quiet` runs.
- Browser demo reports every secret on a line (not just the first per
  rule), HTML-escapes finding output, and states it runs a subset of
  the checks.
- Demo regression test builds its fake AWS sample keys from split
  parts, so GitHub secret scanning no longer flags the test fixture
  as an exposed temporary access key.

### Fixed

- Browser demo Scan button did nothing: an invalid JavaScript regex
  range (`your[_- ]`) broke the whole demo script. Fixed the pattern,
  added a visible error state, and added a Node-based regression test
  that clicks Scan and checks the findings output.

## 2.0.0

### Added

- **Secret Leak Guard GitHub Action** (`action.yml`): one-step CI gate
  with pull request annotations, step summary, SARIF upload to GitHub
  code scanning, baseline and exclude inputs, and a findings-count
  output.
- **pre-commit framework hooks** (`.pre-commit-hooks.yaml`): `leaklynx`
  for staged files and `leaklynx-staged` for the staged diff.
- 10 new provider rules: Shopify, Square, DigitalOcean, Linear, age
  secret keys, HashiCorp Vault, Doppler, Supabase, Cloudflare and
  OpenRouter. 38 checks in total.
- `--annotations` prints redacted GitHub Actions workflow commands.
- `--github-summary` appends a redacted Markdown table to
  `$GITHUB_STEP_SUMMARY`.
- `--entropy-threshold` tunes high-entropy sensitivity.
- `--list-rules` lists every detection check.
- Browser demo in `docs/`, new logo, favicon and social preview.

### Fixed

- OpenRouter keys (`sk-or-v1-...`) are no longer mislabelled as
  OpenAI keys.

## 1.1.0

### Added

- `.env` file scanning: unquoted `KEY=value` secrets in `.env`,
  `.env.*` and `*.env` files are now detected, with placeholder,
  `${VAR}` reference and public-key (`NEXT_PUBLIC_...`) filtering.
- A single repository path can now be given with `--staged`,
  `--git-history` and `--install-hook` (for example
  `leaklynx ./my-repo --staged`) instead of being silently ignored.

### Fixed

- Anthropic API keys (`sk-ant-...`) were mislabelled as OpenAI keys.
- `ENCRYPTED PRIVATE KEY` and `PGP PRIVATE KEY BLOCK` headers were
  not detected.
- Generic assignments with quoted keys, such as JSON
  `{"password": "..."}` and dict literals, were missed.
- Unquoted `Authorization: Bearer ...` headers were missed.
- A line containing two secrets leaked the second secret in full
  through the first finding's snippet; snippets now redact every
  secret on the line, and terminal control characters from scanned
  files are stripped from reports.
- Scanning a path that does not exist reported "Clean" with exit
  code 0; it now fails with an error and exit code 2.
- Overlapping scan paths reported duplicate findings; each file is
  now scanned once.
- Symlinked files inside a scanned tree are no longer followed, so a
  repository cannot make the scanner read files outside the tree.
  Naming a symlinked file explicitly still scans it.
- `--exclude` and `--max-size` now also apply to explicitly named
  files.
- Malformed baseline files, unwritable report/baseline paths and
  invalid `--max-size` / `--max-commits` values now produce clean
  errors instead of tracebacks or silent clean scans.
- CSV reports neutralise spreadsheet formula injection from scanned
  file names and values.
- Added diff lines whose content starts with `++` were skipped in
  staged/history scans.
- The pre-commit hook installer now honours `core.hooksPath`.

### Changed

- CI runs on Python 3.10-3.13 with read-only permissions, and the
  self-scan gate now fails on high severity findings, not only
  critical ones.

## 1.0.0

- Initial release: 26 credential-format rules, generic assignment and
  high-entropy detection, file/staged/git-history scan modes,
  pre-commit hook installer, baselines, and text/JSON/CSV/SARIF
  reports with redacted output by default.
