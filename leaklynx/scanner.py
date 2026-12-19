"""LeakLynx scanning engine: files, folders, staged changes, git history."""
from __future__ import annotations

import fnmatch
import hashlib
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .patterns import RULES, entropy_candidates, is_placeholder, _ENV_REF

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env",
    ".idea", ".vscode", "dist", "build", "target", ".next", ".tox",
    "vendor", "bower_components", ".terraform", "coverage", ".pytest_cache",
}
SKIP_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip",
    ".gz", ".tar", ".exe", ".dll", ".so", ".dylib", ".class", ".jar",
    ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".mov", ".bin",
    ".pyc", ".lock",
}
ALLOW_MARKER = "leaklynx:allow"


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    file: str
    line: int
    secret: str
    description: str
    snippet: str = ""
    source: str = "file"  # file | staged | history

    @property
    def redacted(self) -> str:
        s = self.secret
        if len(s) <= 8:
            return s[:2] + "•••"
        return f"{s[:4]}••••{s[-2:]}"

    @property
    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.file}|{self.secret}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self, show_secret: bool = False) -> dict:
        return {
            "rule": self.rule_id,
            "name": self.rule_name,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "secret": self.secret if show_secret else self.redacted,
            "fingerprint": self.fingerprint,
            "description": self.description,
            "source": self.source,
        }


@dataclass
class ScanResult:
    findings: list = field(default_factory=list)
    files_scanned: int = 0
    lines_scanned: int = 0


def _snippet(line: str, secret: str) -> str:
    text = line.strip()
    if secret and secret in text:
        text = text.replace(secret, secret[:4] + "••••")
    return text[:160]


def scan_line(line: str, file: str, lineno: int, source: str = "file",
              entropy: bool = True) -> list[Finding]:
    if ALLOW_MARKER in line:
        return []
    findings: list[Finding] = []
    seen_secrets: set[str] = set()
    for rule in RULES:
        for m in rule.regex.finditer(line):
            secret = m.group(rule.secret_group) if rule.secret_group else m.group(0)
            if not secret or secret in seen_secrets:
                continue
            if rule.id in ("generic-assignment", "bearer-token") and is_placeholder(secret):
                continue
            if rule.id == "generic-assignment" and _ENV_REF.search(line):
                continue
            seen_secrets.add(secret)
            findings.append(Finding(
                rule_id=rule.id, rule_name=rule.name, severity=rule.severity,
                file=file, line=lineno, secret=secret,
                description=rule.description, snippet=_snippet(line, secret),
                source=source,
            ))
    if entropy:
        for value, _pos in entropy_candidates(line):
            if value in seen_secrets or any(value in s or s in value for s in seen_secrets):
                continue
            seen_secrets.add(value)
            findings.append(Finding(
                rule_id="high-entropy", rule_name="High-entropy string",
                severity="medium", file=file, line=lineno, secret=value,
                description="A random-looking high-entropy string. "
                            "Verify it is not a hard-coded secret.",
                snippet=_snippet(line, value), source=source,
            ))
    return findings


def load_ignore_patterns(root: Path) -> list[str]:
    patterns = []
    ignore_file = root / ".leaklynxignore"
    if ignore_file.is_file():
        for raw in ignore_file.read_text(errors="ignore").splitlines():
            line = raw.strip()
            if line and not line.startswith("#"):
                patterns.append(line)
    return patterns


def _ignored(rel: str, patterns: list[str]) -> bool:
    # Normalise separators so ignore patterns like "tests/" or
    # "tests/*" match on Windows paths too, not only POSIX ones.
    rel = rel.replace("\\", "/")
    if rel.startswith("./"):
        rel = rel[2:]
    normalised = []
    for p in patterns:
        p = p.replace("\\", "/")
        normalised.append(p[2:] if p.startswith("./") else p)
    return any(
        fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p.rstrip("/") + "/*")
        or rel.startswith(p.rstrip("/") + "/")
        for p in normalised
    )


def iter_files(paths, excludes, max_size: int):
    for raw in paths:
        path = Path(raw)
        if path.is_file():
            yield path, path.name
            continue
        if not path.is_dir():
            continue
        ignore = load_ignore_patterns(path)
        for dirpath, dirnames, filenames in os.walk(path):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                fpath = Path(dirpath) / name
                rel = fpath.relative_to(path).as_posix()
                if fpath.suffix.lower() in SKIP_EXTS:
                    continue
                if _ignored(rel, ignore) or _ignored(rel, excludes):
                    continue
                try:
                    if fpath.stat().st_size > max_size:
                        continue
                except OSError:
                    continue
                yield fpath, rel


def scan_paths(paths, excludes=(), max_size: int = 2_000_000,
               entropy: bool = True) -> ScanResult:
    result = ScanResult()
    for fpath, rel in iter_files(paths, list(excludes), max_size):
        try:
            data = fpath.read_bytes()
        except OSError:
            continue
        if b"\x00" in data[:4096]:  # binary
            continue
        result.files_scanned += 1
        text = data.decode("utf-8", errors="ignore")
        for i, line in enumerate(text.splitlines(), 1):
            result.lines_scanned += 1
            result.findings.extend(scan_line(line, rel, i, entropy=entropy))
    return result


def _scan_diff(diff_text: str, source: str, entropy: bool = True) -> ScanResult:
    result = ScanResult()
    current_file = "?"
    lineno = 0
    seen_files = set()
    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
            seen_files.add(current_file)
        elif line.startswith("@@"):
            try:
                lineno = int(line.split("+")[1].split(",")[0].split(" ")[0]) - 1
            except (IndexError, ValueError):
                lineno = 0
        elif line.startswith("+") and not line.startswith("+++"):
            lineno += 1
            result.lines_scanned += 1
            result.findings.extend(
                scan_line(line[1:], current_file, lineno, source=source, entropy=entropy))
        elif not line.startswith("-"):
            lineno += 1
    result.files_scanned = len(seen_files)
    return result


def _git(args: list[str], cwd: str = ".") -> str:
    proc = subprocess.run(["git"] + args, cwd=cwd, capture_output=True,
                          text=True, errors="ignore")
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "git command failed")
    return proc.stdout


def scan_staged(cwd: str = ".", entropy: bool = True) -> ScanResult:
    diff = _git(["diff", "--cached", "-U0", "--no-color"], cwd)
    return _scan_diff(diff, "staged", entropy)


def scan_git_history(cwd: str = ".", entropy: bool = True,
                     max_commits: int = 500) -> ScanResult:
    diff = _git(["log", "-p", "-U0", "--no-color", f"-{max_commits}", "--all"], cwd)
    result = _scan_diff(diff, "history", entropy)
    # Same secret in many commits: keep first occurrence per fingerprint.
    seen, unique = set(), []
    for f in result.findings:
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            unique.append(f)
    result.findings = unique
    return result


def install_pre_commit_hook(cwd: str = ".") -> Path:
    git_dir = Path(_git(["rev-parse", "--git-dir"], cwd).strip())
    if not git_dir.is_absolute():
        git_dir = Path(cwd) / git_dir
    hooks = git_dir / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    hook = hooks / "pre-commit"
    script = (
        "#!/bin/sh\n"
        "# LeakLynx pre-commit hook: block commits containing secrets\n"
        "python -m leaklynx --staged --fail-on high\n"
    )
    if hook.exists() and "leaklynx" not in hook.read_text(errors="ignore"):
        raise RuntimeError(f"existing pre-commit hook found at {hook}; not overwriting")
    hook.write_text(script)
    hook.chmod(0o755)
    return hook
