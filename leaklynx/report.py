"""LeakLynx reports: colourful text, JSON, CSV, SARIF."""
from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter
from urllib.parse import quote

from . import __version__
from .scanner import SEVERITY_ORDER, sanitize_text
from .style import COLORS, fg, gradient, pill


def summary_counts(findings) -> Counter:
    return Counter(f.severity for f in findings)


def text_report(result, color: bool = True, show_secret: bool = False) -> str:
    findings = sorted(result.findings,
                      key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line))
    lines: list[str] = []
    if not findings:
        lines.append(fg(COLORS["ok"],
                        "✅  Clean. No secrets found. The lynx saw nothing suspicious.",
                        color, bold=True))
    for f in findings:
        bar = fg(COLORS[f.severity], "▌", color, bold=True)
        secret = sanitize_text(f.secret if show_secret else f.redacted)
        lines.append(f"{bar} {pill(f.severity, color)} "
                     f"{fg(COLORS['accent'], f.rule_name, color, bold=True)}")
        lines.append(f"{bar}   📄 {sanitize_text(f.file)}:{f.line}   🔑 {secret}   [{f.source}]")
        lines.append(f"{bar}   {fg(COLORS['muted'], f.description, color)}")
        if f.snippet:
            lines.append(f"{bar}   {fg(COLORS['muted'], sanitize_text(f.snippet), color)}")
        lines.append("")
    counts = summary_counts(findings)
    width = 58
    border = gradient("═" * width, color)
    lines.append(border)
    title = "🦉 LEAKLYNX SUMMARY" if False else "👁️  LEAKLYNX SUMMARY"
    lines.append(fg(COLORS["accent"], title, color, bold=True))
    lines.append(f"   Files scanned : {result.files_scanned}")
    lines.append(f"   Lines scanned : {result.lines_scanned}")
    lines.append(f"   Findings      : {len(findings)}")
    for sev in ("critical", "high", "medium", "low"):
        if counts.get(sev):
            lines.append(f"     {pill(sev, color)}  {counts[sev]}")
    if findings:
        lines.append(fg(COLORS["high"],
                        "   ⚠️  Rotate every leaked secret. Deleting the line is not enough, "
                        "git history remembers.", color))
    lines.append(border)
    return "\n".join(lines)


def json_report(result, show_secret: bool = False) -> str:
    payload = {
        "tool": "leaklynx",
        "version": __version__,
        "files_scanned": result.files_scanned,
        "lines_scanned": result.lines_scanned,
        "findings": [f.to_dict(show_secret) for f in result.findings],
        "summary": dict(summary_counts(result.findings)),
    }
    return json.dumps(payload, indent=2)


def _csv_cell(value):
    # Neutralise spreadsheet formula injection: a scanned file name or
    # value starting with =, +, - or @ must not execute when the CSV
    # report is opened in Excel or Sheets.
    if isinstance(value, str):
        # Strip terminal controls first: a file name with ESC/newline
        # must not land raw in the CSV.
        value = sanitize_text(value)
        if value.lstrip(" \t")[:1] in ("=", "+", "-", "@"):
            return "'" + value
    return value


def csv_report(result, show_secret: bool = False) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["severity", "rule", "name", "file", "line", "secret",
                     "fingerprint", "source", "description"])
    for f in result.findings:
        writer.writerow([_csv_cell(cell) for cell in (
            f.severity, f.rule_id, f.rule_name, f.file, f.line,
            f.secret if show_secret else f.redacted,
            f.fingerprint, f.source, f.description)])
    return buf.getvalue()


def sarif_report(result, show_secret: bool = False) -> str:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules, seen = [], set()
    results = []
    for f in result.findings:
        if f.rule_id not in seen:
            seen.add(f.rule_id)
            rules.append({
                "id": f.rule_id,
                "name": re.sub(r"[^A-Za-z0-9]", "", f.rule_name),
                "shortDescription": {"text": f.rule_name},
                "fullDescription": {"text": f.description},
            })
        results.append({
            "ruleId": f.rule_id,
            "level": level[f.severity],
            "message": {"text": f"{f.rule_name}: {f.description} "
                                f"({f.secret if show_secret else f.redacted})"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": quote(
                        re.sub(r"^[A-Za-z]:/", "",
                               f.file.replace("\\", "/")).lstrip("/"),
                        safe="/-._~")},
                    "region": {"startLine": max(f.line, 1)},
                }
            }],
            "partialFingerprints": {"leaklynx/v1": f.fingerprint},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "LeakLynx",
                "version": __version__,
                "informationUri": "https://github.com/solohackerzorg/leaklynx",
                "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


def _gh_escape(value: str) -> str:
    # Workflow-command property escaping: a scanned file name must not
    # be able to break out of the annotation and inject commands.
    return (sanitize_text(str(value)).replace("%", "%25")
            .replace("\r", "%0D").replace("\n", "%0A")
            .replace(":", "%3A").replace(",", "%2C"))


def github_annotations(result) -> str:
    """GitHub Actions workflow commands: one annotation per finding.

    Secrets are always redacted here; annotations land in public CI
    logs and on pull requests, so --show-secrets never applies.
    """
    level = {"critical": "error", "high": "error",
             "medium": "warning", "low": "notice"}
    lines = []
    for f in result.findings:
        title = _gh_escape(f"LeakLynx: {f.rule_name} ({f.severity})")
        message = _gh_escape(
            f"{f.description} Redacted value: {f.redacted}. "
            "Rotate the secret; deleting the line is not enough.")
        lines.append(
            f"::{level[f.severity]} file={_gh_escape(f.file)},"
            f"line={max(f.line, 1)},title={title}::{message}")
    return "\n".join(lines)


def _md_cell(value: str) -> str:
    # A file name or redacted value must not break out of its table
    # cell or code span in the step summary.
    # GFM code spans do not process backslash escapes, so a backtick
    # is replaced with a quote instead of being escaped.
    return (sanitize_text(str(value)).replace("\\", "\\\\")
            .replace("`", "'").replace("|", "\\|"))


def markdown_summary(result) -> str:
    """Markdown table for $GITHUB_STEP_SUMMARY. Always redacted."""
    counts = summary_counts(result.findings)
    lines = ["## LeakLynx Secret Leak Guard", ""]
    if not result.findings:
        lines.append("Clean. No secrets found in "
                     f"{result.files_scanned} files.")
        return "\n".join(lines) + "\n"
    lines.append(f"**{len(result.findings)} finding(s)** in "
                 f"{result.files_scanned} files scanned: "
                 + ", ".join(f"{counts[s]} {s}" for s in
                             ("critical", "high", "medium", "low")
                             if counts.get(s)) + ".")
    lines += ["", "| Severity | Rule | File | Line | Value |",
              "|---|---|---|---|---|"]
    for f in sorted(result.findings,
                    key=lambda x: (-SEVERITY_ORDER[x.severity],
                                   x.file, x.line)):
        cell = _md_cell(f.file)
        lines.append(f"| {f.severity} | {f.rule_name} | `{cell}` "
                     f"| {f.line} | `{_md_cell(f.redacted)}` |")
    lines += ["", "Rotate every leaked secret. Deleting the line is "
              "not enough, git history remembers."]
    return "\n".join(lines) + "\n"
