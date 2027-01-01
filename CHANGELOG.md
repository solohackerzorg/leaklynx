# Changelog

## 2.2.0

### Added

- **`--stdin` scanning:** pipe text straight into LeakLynx, for example
  `git show HEAD:app.py | leaklynx --stdin`, without writing a temp file
  that might itself get committed. `--stdin-filename NAME` (default
  `stdin.txt`) names the input in reports and enables `.env`/config
  detection for piped env files. Binary or oversized input is a clean
  error, never a false clean.
- **Config file scanning:** unquoted secret values in INI, YAML, TOML,
  properties, `.npmrc` and AWS `credentials` files are now detected,
  with placeholder, `${VAR}`, GitHub Actions `${{ secrets... }}` and
  vault-value filtering.
- UTF-16 and UTF-32 encoded files are decoded and scanned instead of
  being skipped as binary.
- Four new provider rules: Stripe webhook secrets, Google OAuth client
  secrets, Slack app-level tokens and PuTTY private keys, plus the
  `rediss://`, `amqps://`, `mariadb://` and `cockroachdb://` database
  URL schemes. 43 checks in total.
- Browser demo: visible FAQ with matching structured data, sitemap and
  robots files, and the sample code is built in JavaScript from split
  parts so no complete fake key sits in the HTML.

### Fixed

- Prefixed secret names such as `my_api_key`, `db_password`,
  `jwt_secret` and `refresh_token` were missed by the generic
  assignment rule, including quoted YAML values such as
  `db_password: "..."`. They are now detected, while `password_hash`,
  `api_key_id`, `tokenizer` and `secretary` stay clean.
- Placeholder filtering no longer suppresses real values that merely
  start with a placeholder word, such as `testing12345` or
  `noneShallPass99`; `test_password_1`, `your_api_key_here` and
  `changeme123` are still ignored.
- `.env` and config key vocabulary now covers `PASSWD`, `PASSPHRASE`,
  `DB_PASS`, `signingkey` and `privatekey`, and `.env` keys may contain
  dots and dashes. `PASSPORT_NUMBER` stays clean.
- Snippets mask token characters adjacent to a partially captured
  secret, so an un-captured tail can no longer leak into terminal
  output, and Bearer tokens may contain base64 `+`, `/` and `=`.
  Short secrets (8 characters or fewer) are redacted completely
  instead of revealing their first characters.
- FIFOs, sockets and devices no longer hang a tree scan, naming one
  explicitly is a clear error, file reads are capped at `--max-size`,
  and git subprocesses time out instead of running forever.
- A `--max-size` so small it rounds to 0 bytes is rejected instead of
  skipping every file and reporting Clean. `--exclude` now applies to
  `--staged` and `--git-history` scans, `--max-size` warns when it
  cannot apply, report and baseline files inside the scanned tree are
  not scanned themselves, and writing a baseline under
  `--min-severity` warns that it is partial.
- The pre-commit hook installer only overwrites a previous LeakLynx
  hook, never a combined hook with other checks, and the installed
  hook prefers the `leaklynx` command with a `python3` fallback
  instead of assuming `python` exists.
- `NO_COLOR` disables colour by presence (even when empty) and
  `TERM=dumb` is honoured.
- CSV cells are stripped of terminal control characters, SARIF rule
  names are single tokens and Windows drive paths become relative
  URIs, Markdown summary cells no longer break on backticks, and
  report writing survives file names with undecodable bytes.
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
  rule), HTML-escapes finding output, states it runs a subset of the
  checks, and mirrors the prefixed-key, placeholder and redaction
  fixes above.
- Demo regression test builds its fake AWS sample keys from split
  parts, so GitHub secret scanning no longer flags the test fixture
  as an exposed temporary access key.
- Browser demo Scan button did nothing: an invalid JavaScript regex
  range (`your[_- ]`) broke the whole demo script. Fixed the pattern,
  added a visible error state, and added a Node-based regression test
  that clicks Scan and checks the findings output.
- Version numbers in the package, `--version` output and reports now
  match the release (they had lagged behind at 2.0.0).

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
