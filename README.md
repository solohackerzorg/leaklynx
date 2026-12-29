# LeakLynx: Open Source Secrets Scanner CLI to Find Leaked API Keys, Tokens and Passwords in Code

[![LeakLynx tests status](https://github.com/solohackerzorg/leaklynx/actions/workflows/tests.yml/badge.svg)](https://github.com/solohackerzorg/leaklynx/actions/workflows/tests.yml)
[![LeakLynx MIT license](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![LeakLynx requires Python 3.10 or newer](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Star LeakLynx on GitHub](https://img.shields.io/github/stars/solohackerzorg/leaklynx?style=social)](https://github.com/solohackerzorg/leaklynx/stargazers)

**LeakLynx is a free, open source secrets scanner written in Python that finds leaked API keys, access tokens, passwords, database credentials and private keys in your code, staged git changes and git history, before they reach GitHub.** Zero dependencies, a colourful terminal interface, redacted output by default, and JSON, CSV and SARIF reports for CI pipelines and GitHub code scanning.

One hard-coded AWS key pushed to a public repository can be found by bots within minutes and used to mine crypto, steal data or run up a cloud bill. LeakLynx is the pre-push check that catches the leak while it is still only on your machine, with the eyes of a lynx.

```powershell
leaklynx .                # scan the current project
leaklynx --staged         # scan staged changes (pre-commit mode)
leaklynx --git-history    # scan secrets in past commits (500 by default)
leaklynx --install-hook   # block secret commits automatically
```

## Why use a secrets scanner?

Developers leak credentials by accident every day: an API key pasted for a quick test, a `.env` value copied into a config file, a database URL with the password inside it, a private key committed with the project. Git never forgets, so deleting the line in the next commit does not remove the secret from history. A secrets scanner such as LeakLynx, gitleaks or trufflehog searches code for known credential formats and high-entropy strings so the leak is caught and rotated before attackers find it. LeakLynx focuses on being fast to install, easy to read and safe by default: it never prints a full secret unless you explicitly ask.

## Features

- **26 detection rules** for real credential formats: AWS access and secret keys, Google API keys and service-account JSON, GitHub and GitLab tokens, Slack tokens and webhooks, Stripe keys, OpenAI and Anthropic API keys, SendGrid, Twilio, npm and PyPI tokens, Telegram bot tokens, Discord webhooks, JWTs, Azure storage connection strings, Heroku keys, PEM private keys, database URLs with passwords, URLs with embedded credentials and hard-coded Bearer tokens.
- **Generic secret detection** for `api_key = "..."`, `password = "..."`, `client_secret = "..."` style assignments, including quoted keys in JSON and dict literals (`{"password": "..."}`), with placeholder filtering so `your_api_key_here` and `changeme` do not cry wolf.
- **`.env` file scanning:** unquoted `KEY=value` secrets in `.env`, `.env.production` and `*.env` files are caught too, while placeholders, `${VAR}` references and public keys such as `NEXT_PUBLIC_...` are ignored.
- **High-entropy detection** using Shannon entropy to catch random-looking secrets that match no known format, while skipping plain hashes and checksums.
- **Three scan modes:** files and folders, staged git changes for pre-commit checks, and full git history to audit secrets committed in the past.
- **Pre-commit hook installer:** `leaklynx --install-hook` blocks any commit that contains a high or critical secret.
- **Baseline support:** accept known findings once with `--write-baseline`, then only new leaks fail the build. Baselines store fingerprints, never the secrets themselves.
- **Reports for humans and machines:** colourful terminal output with severity pills, plus JSON, CSV and SARIF (GitHub code scanning) export.
- **Redacted by default:** findings show `AKIA••••LE`, not the full credential, so reports are safe to share in issues and CI logs.
- **Severity levels and exit codes:** critical, high, medium and low findings, `--min-severity` filtering and `--fail-on` control for CI gates.
- **False-positive controls:** `.leaklynxignore` file, `--exclude` globs, inline `# leaklynx:allow` comments, binary and vendor folder skipping. Symlinked files inside a scanned tree are not followed, and a path that does not exist fails with an error instead of reporting clean.
- **Zero dependencies, pure Python 3.10+.** Runs on Windows (PowerShell and cmd), macOS and Linux. Colour output auto-disables when piped or with `--no-color`.
- **Interactive menu** when run without arguments, plus a gradient banner by Muhammad Naseer.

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

Install the pre-commit hook so leaks are blocked automatically:

```bash
leaklynx --install-hook
```

Export a SARIF report for GitHub code scanning or a JSON report for scripts:

```bash
leaklynx . --format sarif --output leaklynx.sarif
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

Yes. LeakLynx exits with code 1 when a finding meets the `--fail-on` threshold (high by default), and it can write JSON, CSV or SARIF reports. Upload the SARIF file with GitHub code scanning to see findings in the Security tab.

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

- More provider rules (Shopify, Square, DigitalOcean, Cloudflare)
- GitHub Action wrapper for one-line CI setup
- Optional verified-live checks for providers that support safe validation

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
