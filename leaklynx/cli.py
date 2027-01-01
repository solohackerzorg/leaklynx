"""LeakLynx command-line interface."""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
from pathlib import Path

from . import __version__
from .patterns import RULES
from .report import (
    csv_report,
    github_annotations,
    json_report,
    markdown_summary,
    sarif_report,
    text_report,
)
from .scanner import (
    SEVERITY_ORDER,
    decode_text,
    install_pre_commit_hook,
    scan_git_history,
    scan_paths,
    scan_staged,
    scan_text,
)
from .style import banner, colors_enabled, enable_windows_ansi, gradient


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="leaklynx",
        description="LeakLynx: find leaked API keys, tokens, passwords and "
                    "private keys before they reach GitHub.",
    )
    p.add_argument("paths", nargs="*", help="files or folders to scan (default: interactive menu / current folder)")
    p.add_argument("--staged", action="store_true", help="scan staged git changes only (pre-commit mode)")
    p.add_argument("--git-history", action="store_true", help="scan git history for secrets ever committed")
    p.add_argument("--max-commits", type=int, default=500, help="history depth for --git-history")
    p.add_argument("--install-hook", action="store_true", help="install LeakLynx as a git pre-commit hook")
    p.add_argument("--stdin", action="store_true",
                   help="scan text piped on standard input, for example "
                        "git show HEAD:app.py | leaklynx --stdin")
    p.add_argument("--stdin-filename", metavar="NAME", default=None,
                   help="file name to report for --stdin input and to use "
                        "for .env/config detection (default: stdin.txt)")
    p.add_argument("--format", choices=["text", "json", "csv", "sarif"], default="text")
    p.add_argument("--output", "-o", help="write the report to this file")
    p.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="low")
    p.add_argument("--fail-on", choices=list(SEVERITY_ORDER) + ["none"], default="high",
                   help="exit 1 when a finding is at least this severe (default: high)")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="exclude paths matching GLOB (repeatable)")
    p.add_argument("--max-size", type=float, default=None, metavar="MB",
                   help="skip files larger than this many MB (default: 2); "
                        "also caps --stdin input")
    p.add_argument("--no-entropy", action="store_true", help="disable high-entropy detection")
    p.add_argument("--entropy-threshold", type=float, default=4.5, metavar="BITS",
                   help="Shannon entropy threshold for random-looking "
                        "secrets (default: 4.5; lower = more sensitive)")
    p.add_argument("--annotations", action="store_true",
                   help="print GitHub Actions annotations (always redacted) "
                        "after the report")
    p.add_argument("--github-summary", action="store_true",
                   help="append a Markdown summary to $GITHUB_STEP_SUMMARY "
                        "when running in GitHub Actions")
    p.add_argument("--list-rules", action="store_true",
                   help="list every detection rule and exit")
    p.add_argument("--show-secrets", action="store_true",
                   help="show full secrets instead of redacted values (careful!)")
    p.add_argument("--baseline", metavar="FILE",
                   help="suppress findings whose fingerprint is in this baseline JSON")
    p.add_argument("--write-baseline", metavar="FILE",
                   help="write current findings as a baseline JSON and exit 0")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--quiet", "-q", action="store_true", help="no banner")
    p.add_argument("--version", action="version", version=f"leaklynx {__version__}")
    return p


def _interactive() -> list[str] | None:
    print(gradient("  What should the lynx scan?"))
    print("   [1] Current folder")
    print("   [2] A folder or file path")
    print("   [3] Staged git changes")
    print("   [4] Git history")
    try:
        choice = input("  Choice [1]: ").strip() or "1"
    except EOFError:
        return ["."]
    if choice == "2":
        try:
            return [input("  Path: ").strip() or "."]
        except EOFError:
            return ["."]
    if choice == "3":
        return ["--staged"]
    if choice == "4":
        return ["--git-history"]
    return ["."]


def main(argv: list[str] | None = None) -> int:
    enable_windows_ansi()
    # A file name with surrogateescape bytes must not crash report
    # printing/writing with UnicodeEncodeError.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")  # type: ignore[union-attr]
        except Exception:
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.max_size is not None and (
            not math.isfinite(args.max_size) or args.max_size <= 0
            or int(args.max_size * 1_000_000) < 1):
        # A size that rounds to 0 bytes would skip every file and
        # report a false Clean.
        parser.error("--max-size is too small (minimum 0.000001 MB)")
    max_size_bytes = max(1, int((args.max_size or 2.0) * 1_000_000))
    if args.stdin and (args.paths or args.staged or args.git_history
                       or args.install_hook):
        parser.error("--stdin cannot be combined with paths, --staged, "
                     "--git-history or --install-hook")
    if args.stdin_filename and not args.stdin:
        parser.error("--stdin-filename requires --stdin")
    if (args.staged or args.git_history) and args.max_size is not None:
        print("Warning: --max-size does not apply to "
              "--staged/--git-history; ignoring it.", file=sys.stderr)
    if args.stdin and args.exclude:
        print("Warning: --exclude does not apply to --stdin; "
              "ignoring it.", file=sys.stderr)
    if args.max_commits < 1:
        parser.error("--max-commits must be at least 1")
    if not 0 < args.entropy_threshold <= 8:
        parser.error("--entropy-threshold must be between 0 and 8")
    if args.list_rules:
        for rule in RULES:
            print(f"{rule.id:<22} [{rule.severity:<8}] {rule.name}")
        print(f"{'env-secret':<22} [{'high':<8}] Secret in .env file")
        print(f"{'config-secret':<22} [{'high':<8}] Secret in config file")
        print(f"{'high-entropy':<22} [{'medium':<8}] High-entropy string")
        print(f"\n{len(RULES) + 3} checks in total.")
        return 0
    color = colors_enabled(args.no_color) and args.format == "text" and not args.output

    if not args.quiet and args.format == "text" and not args.stdin:
        print(banner(color))
        print()

    repo = "."
    if args.staged or args.git_history or args.install_hook:
        if len(args.paths) > 1:
            print("❌ Give at most one repository path with "
                  "--staged/--git-history/--install-hook", file=sys.stderr)
            return 2
        if args.paths:
            repo = args.paths[0]

    if args.install_hook:
        try:
            hook = install_pre_commit_hook(repo)
        except RuntimeError as exc:
            print(f"❌ {exc}", file=sys.stderr)
            return 2
        print(f"✅ Pre-commit hook installed: {hook}")
        print("   Commits containing high/critical secrets will now be blocked.")
        return 0

    paths = args.paths
    if not paths and not args.staged and not args.git_history and not args.stdin:
        if (args.format == "text" and not args.quiet
                and sys.stdin.isatty() and sys.stdout.isatty()):
            picked = _interactive()
            if picked == ["--staged"]:
                args.staged = True
            elif picked == ["--git-history"]:
                args.git_history = True
            else:
                paths = picked or ["."]
        else:
            paths = ["."]

    entropy = not args.no_entropy
    try:
        if args.stdin:
            buffer = getattr(sys.stdin, "buffer", None)
            if buffer is not None:
                data = buffer.read(max_size_bytes + 1)
            else:
                data = sys.stdin.read().encode("utf-8", "ignore")
            if len(data) > max_size_bytes:
                print(f"❌ stdin input is larger than --max-size "
                      f"({max_size_bytes} bytes); refusing to scan a "
                      "truncated input.", file=sys.stderr)
                return 2
            text = decode_text(data)
            if text is None:
                print("❌ stdin input looks binary; pipe text instead.",
                      file=sys.stderr)
                return 2
            result = scan_text(
                text, filename=args.stdin_filename or "stdin.txt",
                entropy=entropy,
                entropy_threshold=args.entropy_threshold)
        elif args.staged:
            result = scan_staged(cwd=repo, entropy=entropy,
                                 entropy_threshold=args.entropy_threshold,
                                 excludes=args.exclude)
        elif args.git_history:
            result = scan_git_history(
                cwd=repo, entropy=entropy, max_commits=args.max_commits,
                entropy_threshold=args.entropy_threshold,
                excludes=args.exclude)
        else:
            # Never scan our own report/baseline files when they sit
            # inside the scanned tree (a --show-secrets report would
            # re-flag itself on the next run).
            own_files = [item for item in (args.output, args.write_baseline,
                                           args.baseline) if item]
            result = scan_paths(
                paths, excludes=args.exclude,
                max_size=max_size_bytes, entropy=entropy,
                entropy_threshold=args.entropy_threshold,
                exclude_paths=own_files)
    except (RuntimeError, OSError) as exc:
        print(f"❌ {exc}", file=sys.stderr)
        return 2

    min_level = SEVERITY_ORDER[args.min_severity]
    result.findings = [f for f in result.findings
                       if SEVERITY_ORDER[f.severity] >= min_level]

    if args.write_baseline:
        if args.min_severity != "low":
            print("Warning: writing a partial baseline because "
                  "--min-severity filters findings; later runs at the "
                  "default severity will report the rest as new.",
                  file=sys.stderr)
        data = {"fingerprints": sorted({f.fingerprint for f in result.findings})}
        try:
            Path(args.write_baseline).write_text(
                json.dumps(data, indent=2), encoding="utf-8",
                errors="backslashreplace")
        except (OSError, UnicodeError) as exc:
            print(f"❌ Cannot write baseline: {exc}", file=sys.stderr)
            return 2
        print(f"✅ Baseline written: {args.write_baseline} "
              f"({len(data['fingerprints'])} fingerprints, no secrets stored)")
        return 0

    if args.baseline:
        try:
            payload = json.loads(Path(args.baseline).read_text())
            if not isinstance(payload, dict) or not isinstance(
                    payload.get("fingerprints", []), list):
                raise ValueError("expected a JSON object with a "
                                 "'fingerprints' list")
            known = {str(fp) for fp in payload.get("fingerprints", [])}
        except (OSError, ValueError) as exc:
            print(f"❌ Cannot read baseline: {exc}", file=sys.stderr)
            return 2
        before = len(result.findings)
        result.findings = [f for f in result.findings if f.fingerprint not in known]
        if before != len(result.findings) and args.format == "text":
            print(f"ℹ️  {before - len(result.findings)} known finding(s) suppressed by baseline.\n")

    if args.format == "json":
        report = json_report(result, args.show_secrets)
    elif args.format == "csv":
        report = csv_report(result, args.show_secrets)
    elif args.format == "sarif":
        report = sarif_report(result, args.show_secrets)
    else:
        report = text_report(result, color=color, show_secret=args.show_secrets)

    if args.output:
        try:
            Path(args.output).write_text(report, encoding="utf-8",
                                         errors="backslashreplace")
        except (OSError, UnicodeError) as exc:
            print(f"❌ Cannot write report: {exc}", file=sys.stderr)
            return 2
        print(f"📄 Report written: {args.output} ({len(result.findings)} findings)")
    else:
        print(report)

    if args.annotations and result.findings:
        # Keep stdout machine-readable for JSON/CSV/SARIF consumers;
        # workflow commands are still picked up from stderr.
        print(github_annotations(result),
              file=sys.stderr if args.format != "text" else sys.stdout)
    if args.github_summary:
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            try:
                with open(summary_path, "a", encoding="utf-8",
                          errors="backslashreplace") as fh:
                    fh.write(markdown_summary(result))
            except (OSError, UnicodeError) as exc:
                print(f"Cannot write step summary: {exc}", file=sys.stderr)
    if args.fail_on == "none":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= threshold for f in result.findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
