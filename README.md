<p align="center"><img src="assets/logo.svg" alt="LeakLynx Secret Leak Guard" width="640"></p>

# LeakLynx Secret Leak Guard: GitHub Action, Pre-commit Hook and CLI Secret Scanner

[![LeakLynx tests status](https://github.com/solohackerzorg/leaklynx/actions/workflows/tests.yml/badge.svg)](https://github.com/solohackerzorg/leaklynx/actions/workflows/tests.yml)
[![LeakLynx MIT license](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![LeakLynx requires Python 3.10 or newer](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Star LeakLynx on GitHub](https://img.shields.io/github/stars/solohackerzorg/leaklynx?style=social)](https://github.com/solohackerzorg/leaklynx/stargazers)

**LeakLynx Secret Leak Guard is a free, open source secret scanner that finds leaked API keys, access tokens, passwords, database credentials and private keys in your code, staged git changes and git history, before attackers do.** Run it as a GitHub Action with pull request annotations and SARIF upload, as a pre-commit hook, or as a zero-dependency Python CLI. Redacted output by default, baseline support, and entropy detection for secrets that match no known format. [Try the browser demo](https://solohackerzorg.github.io/leaklynx/).

One hard-coded AWS key pushed to a public repository can be found by bots within minutes and used to mine crypto, steal data or run up a cloud bill. LeakLynx is the pre-push check that catches the leak while it is still only on your machine, with the eyes of a lynx.

```powershell
leaklynx .                # scan the current project
leaklynx --staged         # scan staged changes (pre-commit mode)
leaklynx --git-history    # scan secrets in past commits (500 by default)
leaklynx --install-hook   # block secret commits automatically
git show HEAD:app.py | leaklynx --stdin   # scan piped text, no temp file
```

## Why use a secrets scanner?

Developers leak credentials by accident every day: an API key pasted for a quick test, a `.env` value copied into a config file, a database URL with the password inside it, a private key committed with the project. Git never forgets, so deleting the line in the next commit does not remove the secret from history. A secrets scanner such as LeakLynx, gitleaks or trufflehog searches code for known credential formats and high-entropy strings so the leak is caught and rotated before attackers find it. LeakLynx focuses on being fast to install, easy to read and safe by default: it never prints a full secret unless you explicitly ask.

## Features

- **43 checks** for real credential formats: AWS, Google (API keys and OAuth client secrets), GitHub, GitLab, Slack (tokens, webhooks and app-level tokens), Stripe (secret keys and webhook secrets), Shopify, Square, OpenAI, Anthropic, OpenRouter, SendGrid, Twilio, npm, PyPI, Telegram, Discord, DigitalOcean, Linear, Supabase, Cloudflare, HashiCorp Vault, Doppler, age secret keys, JWTs, Azure, Heroku, PEM and PuTTY private keys, database URLs with passwords (including TLS schemes such as `rediss://` and `amqps://`), embedded-credential URLs, Bearer tokens, `.env` and config-file secrets and high-entropy strings. Run `leaklynx --list-rules` for the full list.
- **Generic secret detection** for `api_key = "..."`, `password = "..."`, `client_secret = "..."` style assignments, including prefixed names such as `my_api_key`, `db_password` and `refresh_token`, and quoted keys in JSON and dict literals (`{"password": "..."}`), with placeholder filtering so `your_api_key_here` and `changeme` do not cry wolf.
- **`.env` and config file scanning:** unquoted `KEY=value` secrets in `.env`, `.env.production` and `*.env` files are caught too, and so are unquoted values in INI, YAML, TOML, properties and AWS `credentials` files (`aws_secret_access_key = ...`, `password: ...`), while placeholders, `${VAR}` and `${{ secrets... }}` references, vault values and public keys such as `NEXT_PUBLIC_...` are ignored. UTF-16 and UTF-32 encoded files (common from Windows editors) are decoded and scanned instead of being skipped as binary.
- **High-entropy detection** using Shannon entropy to catch random-looking secrets that match no known format, while skipping plain hashes and checksums.
- **Four scan modes:** files and folders, staged git changes for pre-commit checks, git history (500 commits by default) to audit secrets committed in the past, and `--stdin` for piped text, so editors and CI snippets can scan without writing a temp file that might itself get committed.
- **GitHub Action:** one step in your workflow, with pull request annotations on the exact diff line, a step summary table, SARIF upload to the Security tab, baseline and exclude inputs, and a `findings-count` output.
- **Pre-commit, two ways:** the pre-commit framework hooks (`leaklynx`, `leaklynx-staged`) or the built-in installer, `leaklynx --install-hook`, which blocks any commit containing a high or critical secret.
- **Baseline support:** accept known findings once with `--write-baseline`, then only new leaks fail the build. Baselines store fingerprints, never the secrets themselves.
- **Reports for humans and machines:** colourful terminal output with severity pills, plus JSON, CSV and SARIF (GitHub code scanning) export.
- **Redacted by default:** findings show `AKIA••••LE`, not the full credential, so reports are safe to share in issues and CI logs.
- **Severity levels and exit codes:** critical, high, medium and low findings, `--min-severity` filtering and `--fail-on` control for CI gates.
- **False-positive controls:** `.leaklynxignore` file, `--exclude` globs, inline `# leaklynx:allow` comments, binary and vendor folder skipping. Symlinked files inside a scanned tree are not followed, and a path that does not exist fails with an error instead of reporting clean.
- **Zero dependencies, pure Python 3.10+.** Runs on Windows (PowerShell and cmd), macOS and Linux. Colour output auto-disables when piped or with `--no-color`.
- **Interactive menu** when run without arguments, plus a gradient banner by Muhammad Naseer.

## GitHub Action: Secret Leak Guard

Add one step to your workflow and every push and pull request is scanned. Findings are annotated on the exact diff line, summarised in the job summary, and can be uploaded as SARIF to GitHub code scanning so they appear in the Security tab.

```yaml
name: Secret Leak Guard
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # only needed for upload-sarif
jobs:
  leaklynx:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: solohackerzorg/leaklynx@v2
        with:
          fail-on: high
          upload-sarif: "true"
```

| Input | Default | What it does |
|---|---|---|
| `path` | `.` | File or folder to scan |
| `fail-on` | `high` | Fail the job at this severity or above (`none` never fails) |
| `min-severity` | `low` | Only report findings at least this severe |
| `baseline` | | Baseline JSON path; known findings are suppressed |
| `exclude` | | Comma-separated globs, for example `tests/*,examples/*` |
| `entropy` | `true` | High-entropy detection on or off |
| `entropy-threshold` | `4.5` | Entropy sensitivity; lower catches more |
| `sarif-file` | `leaklynx.sarif` | SARIF report path; empty disables SARIF |
| `upload-sarif` | `false` | Upload SARIF to GitHub code scanning |
| `annotations` | `true` | Annotate findings on the pull request diff |
| `python-version` | `3.12` | Python used to run the scanner |

Outputs: `findings-count` and `sarif-file`. Annotations, summaries and SARIF are always redacted, so a leaked value never lands in a public CI log.

**Baseline workflow:** run `leaklynx . --write-baseline .leaklynx-baseline.json` once, commit the baseline (it stores fingerprints, never secrets), then pass `baseline: .leaklynx-baseline.json` to the action. Only new leaks fail the build. Fingerprints include the file path as scanned, so write and check the baseline the same way (for example always from the repository root); moving a file, or switching between a tree scan and `--staged`, can make a known finding look new again. Writing a baseline together with `--min-severity` stores only the findings at that severity, so later default-severity runs report the rest as new; LeakLynx warns when you do this.

## Pre-commit hook

With the [pre-commit](https://pre-commit.com) framework:

```yaml
repos:
  - repo: https://github.com/solohackerzorg/leaklynx
    rev: v2.2.0
    hooks:
      - id: leaklynx-staged
```

Or without the framework, `leaklynx --install-hook` installs a git pre-commit hook directly.

## Installation

```bash
git clone https://github.com/solohackerzorg/leaklynx.git
cd leaklynx
pip install .
```

Or run it without installing:

```bash
python -m leaklynx .
```

### Docker (GitHub Container Registry)

No Python needed. Mount the project you want to scan read-only:

```bash
docker run --rm -v "$PWD:/scan:ro" ghcr.io/solohackerzorg/leaklynx:latest /scan
docker run --rm -v "$PWD:/scan:ro" -w /scan ghcr.io/solohackerzorg/leaklynx:2.2.0 --git-history --max-commits 1000
```

The image includes `git`, so history and staged-change scans work against the mounted repository. Nothing is uploaded; scanning happens inside the container.

## Quick start

Scan a project folder:

```bash
leaklynx ./my-project
```

Scan staged changes before committing:

```bash
git add .
leaklynx --staged
```

Audit git history for secrets committed in the past:

```bash
leaklynx --git-history --max-commits 1000
```

Scan piped text without saving it to a file (add `--stdin-filename .env`
when the piped text is an env or config file, so unquoted secrets are
detected too):

```bash
git show HEAD:app.py | leaklynx --stdin
cat .env | leaklynx --stdin --stdin-filename .env
```

Install the pre-commit hook so leaks are blocked automatically:

```bash
leaklynx --install-hook
```

Export a SARIF report for GitHub code scanning or a JSON report for scripts:

```bash
leaklynx . --format sarif --output leaklynx.sarif
leaklynx --list-rules          # every detection check
leaklynx . --format json --output report.json
```

## Example output

```text
▌ [CRITICAL] AWS access key ID
▌   📄 config.py:12   🔑 AKIA••••LE   [file]
▌   AWS access key ID. Pair it with a secret key and the account is open.
▌   AWS_KEY = "AKIA••••"

══════════════════════════════════════════════════════════
👁️  LEAKLYNX SUMMARY
   Files scanned : 128
   Lines scanned : 15420
   Findings      : 1
     [CRITICAL]  1
   ⚠️  Rotate every leaked secret. Deleting the line is not enough, git history remembers.
══════════════════════════════════════════════════════════
```

## How it works

LeakLynx walks your project, skipping `.git`, `node_modules`, virtual environments, build output and binary files. Every text line is checked against format-specific rules first (an AWS key looks like `AKIA...`, a GitHub token like `ghp_...`, a Stripe live key like `sk_live_...`), then against generic assignment patterns, then for high-entropy quoted strings. Placeholder values, environment-variable references such as `os.environ["API_KEY"]`, and lines marked `# leaklynx:allow` are ignored. In `.env` files, unquoted `KEY=value` pairs with secret-looking names are checked as well. Staged and history modes parse `git diff` and `git log -p` output, so only added lines are checked and each unique secret is reported once.

## LeakLynx vs gitleaks vs trufflehog

Gitleaks and trufflehog are excellent, mature scanners written in Go. LeakLynx is the lightweight Python alternative: no binary to download, no config file required, readable source you can audit in an afternoon, redacted terminal output designed for beginners and students, and SARIF export for GitHub code scanning. If you want a secrets scanner you can `pip install`, read, extend with your own rules in one Python file, and run as a pre-commit hook, LeakLynx is built for you.

## Who is this for?

- **Developers** who want a pre-push and pre-commit check against leaked API keys.
- **Students and beginners** learning secure coding, DevSecOps and why secrets belong in environment variables.
- **Bug bounty hunters and security researchers** auditing public repositories for exposed credentials in authorised programmes.
- **Teams** adding a fast secret-scanning gate to CI with JSON or SARIF output.
- **Open source maintainers** checking pull requests and history before a release.

## FAQ: leaked secrets and secret scanning

### How do I check if my GitHub repository contains leaked API keys?

Clone the repository, run `leaklynx .` for the current code and `leaklynx --git-history` for past commits (the latest 500 by default; raise it with `--max-commits`). LeakLynx reports the file, line number, severity and a redacted preview of each credential it finds.

### I committed a secret to GitHub. What should I do?

Rotate or revoke the secret immediately at the provider (AWS, GitHub, Stripe and so on). Removing the line or rewriting git history is not enough, because bots scrape public commits within minutes. Then move the new secret into an environment variable or a secrets manager, and add LeakLynx as a pre-commit hook so it cannot happen again.

### How do I stop secrets from being committed?

Run `leaklynx --install-hook` once inside your repository. Every `git commit` then scans staged changes first and blocks the commit if a high or critical secret is present.

### Does LeakLynx send my code or secrets anywhere?

No. LeakLynx runs fully offline on your machine, has zero dependencies, and redacts secrets in its output by default. The `--show-secrets` flag exists for local verification only; never paste full secrets into issues, chats or CI logs.

### Can I use LeakLynx in CI or GitHub Actions?

Yes. Use the Secret Leak Guard action (`solohackerzorg/leaklynx@v2`) for pull request annotations, a step summary and SARIF upload to the Security tab, or run the CLI directly: it exits with code 1 when a finding meets the `--fail-on` threshold (high by default) and writes JSON, CSV or SARIF reports.

### Can LeakLynx scan text without saving it to a file?

Yes. Pipe text into `leaklynx --stdin`, for example `git show HEAD:app.py | leaklynx --stdin`. Use `--stdin-filename .env` when the piped text is an env or config file so unquoted secrets are detected too. Reports, baselines, `--fail-on` and annotations work the same as in file mode, and binary or oversized input is a clean error instead of a false clean.

### What is a high-entropy string and why is it flagged?

Real secrets are random, and randomness has high Shannon entropy. A quoted string such as a 32-character mix of upper, lower and digits is probably a token even if it matches no known format, so LeakLynx flags it as medium severity for manual review. Plain MD5, SHA-1 and SHA-256 hashes are skipped.

## Development

```bash
git clone https://github.com/solohackerzorg/leaklynx.git
cd leaklynx
pip install pytest
pytest -q
python -m leaklynx . --no-color
```

Detection rules live in `leaklynx/patterns.py`; adding a new provider format is one `Rule(...)` entry plus a test with a fake fixture value.

## Roadmap

- More provider rules (request one in an issue)
- Optional verified-live checks for providers that support safe validation
- GitLab CI and Azure DevOps examples

## Contributing

Issues and pull requests are welcome. If LeakLynx saved you from a leaked key, a star helps other developers find it. Please use fake values in tests and issues, never real secrets.

## Related open source tools

More free, open source security and developer tools by the same author:

- [OrphanDNS subdomain takeover checker](https://github.com/solohackerzorg/orphandns): automated subdomain discovery and dangling CNAME detection for bug bounty recon and DNS security audits.
- [NetDoctor domain health checker](https://github.com/solohackerzorg/netdoctor): check DNS, email authentication, TLS and domain health in one place. [Live demo](https://solohackerzorg.github.io/netdoctor/).
- [PR Tracker GitHub pull request tracker](https://github.com/solohackerzorg/pr-tracker): track your open source pull requests across repositories. [Live demo](https://solohackerzorg.github.io/pr-tracker/).
- [GhostPixel](https://github.com/solohackerzorg/ghostpixel): LSB steganography and XOR vault for BMP images.
- [Muhammad Naseer on GitHub](https://github.com/solohackerzorg): author profile with more security tools and open source contributions.

## Author

Built by **Muhammad Naseer** ([@solohackerzorg](https://github.com/solohackerzorg)), cyber security student and open source contributor from Islamabad, Pakistan.

Follow [@solohackerzorg](https://github.com/solohackerzorg) on GitHub for new security tools and open source contributions.

## License

MIT. See [LICENSE](LICENSE).

---

Keywords: secrets scanner, secret scanning, leaked API key finder, credential leak detection, git secrets scanner, pre-commit secret check, DevSecOps tool, GitHub security, SARIF, bug bounty recon, Python security tool, open source security scanner.
