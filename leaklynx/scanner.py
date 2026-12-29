"""LeakLynx scanning engine: files, folders, staged changes, git history."""
from __future__ import annotations

import fnmatch
import hashlib
import os
import re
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

# .env files hold unquoted KEY=value secrets, which quoted-string rules
# cannot see. These patterns power the dedicated env-secret check.
_ENV_LINE = re.compile(
    r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$")
_ENV_KEY_HINT = re.compile(
    r"(?i)(secret|token|password|passwd|pwd|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|credential|auth|encryption|signing|session[_-]?key)")
_ENV_PUBLIC_KEY = re.compile(r"(?i)^(next_public_|vite_|public_|publishable)")
_ENV_VAR_REF = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$")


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


def sanitize_text(text: str) -> str:
    """Strip terminal control characters from untrusted scanned text.

    A scanned repository must not be able to inject ANSI escapes into
    the terminal through a file name or a finding snippet and spoof
    the report output.
    """
    return "".join(
        ch if (ch == "\t" or ord(ch) >= 0x20 and ord(ch) != 0x7F) else "?"
        for ch in text
    ).replace("\t", " ")


def _snippet(line: str, secrets) -> str:
    # Redact EVERY secret found on the line, not just this finding's:
    # a line holding two credentials must not leak the second one in
    # full through the first finding's snippet.
    text = sanitize_text(line.strip())
    for secret in sorted(secrets, key=len, reverse=True):
        if secret and secret in text:
            text = text.replace(secret, secret[:4] + "••••")
    return text[:160]


def _is_env_file(file: str) -> bool:
    name = file.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def _env_secret(line: str):
    """Return the value of a secret-looking KEY=value in a .env line."""
    m = _ENV_LINE.match(line)
    if not m:
        return None
    key, value = m.group(1), m.group(2).strip()
    if _ENV_PUBLIC_KEY.search(key) or not _ENV_KEY_HINT.search(key):
        return None
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    else:
        # Unquoted values end at a whitespace-separated comment.
        value = value.split(" #", 1)[0].strip()
    if len(value) < 8 or is_placeholder(value):
        return None
    if _ENV_VAR_REF.match(value) or "${" in value:
        return None  # reference to another variable, not a literal
    if "://" in value:
        # A bare URL is not a secret; a URL with an embedded password
        # is already reported by the db-url / basic-auth-url rules.
        return None
    if value.lower() in ("true", "false", "null", "none"):
        return None
    return value


def scan_line(line: str, file: str, lineno: int, source: str = "file",
              entropy: bool = True,
              entropy_threshold: float = 4.5) -> list[Finding]:
    if ALLOW_MARKER in line:
        return []
    pending: list[tuple] = []  # (rule_id, name, severity, secret, description)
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
            pending.append((rule.id, rule.name, rule.severity, secret,
                            rule.description))
    if _is_env_file(file):
        value = _env_secret(line)
        if value and not any(value in s or s in value for s in seen_secrets):
            seen_secrets.add(value)
            pending.append((
                "env-secret", "Secret in .env file", "high", value,
                "A secret-looking variable holds a literal value in a .env "
                "file. Keep .env out of git and rotate the value if it "
                "was ever committed."))
    if entropy:
        for value, _pos in entropy_candidates(line, entropy_threshold):
            if value in seen_secrets or any(value in s or s in value for s in seen_secrets):
                continue
            seen_secrets.add(value)
            pending.append((
                "high-entropy", "High-entropy string", "medium", value,
                "A random-looking high-entropy string. "
                "Verify it is not a hard-coded secret."))
    # A PEM header line is not secret material; keep it readable.
    snippet = _snippet(line, {s for s in seen_secrets
                              if not s.startswith("-----BEGIN")})
    return [Finding(rule_id=rid, rule_name=name, severity=sev, file=file,
                    line=lineno, secret=secret, description=desc,
                    snippet=snippet, source=source)
            for rid, name, sev, secret, desc in pending]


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
    seen: set[str] = set()  # resolved paths, so overlaps scan once

    def fresh(path: Path) -> bool:
        try:
            key = str(path.resolve())
        except OSError:
            key = str(path.absolute())
        if key in seen:
            return False
        seen.add(key)
        return True

    for raw in paths:
        path = Path(raw)
        if path.is_file():
            # An explicitly named file is scanned even if it is a
            # symlink or a skipped extension, but --exclude and the
            # size limit still apply.
            if _ignored(path.name, excludes) or _ignored(str(path), excludes):
                continue
            try:
                if path.stat().st_size > max_size:
                    continue
            except OSError:
                continue
            if fresh(path):
                yield path, path.name
            continue
        if not path.is_dir():
            # Never report "clean" for a path that does not exist:
            # a typo in CI must fail loudly, not pass the gate.
            raise FileNotFoundError(f"path does not exist: {raw}")
        ignore = load_ignore_patterns(path)
        for dirpath, dirnames, filenames in os.walk(path):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                fpath = Path(dirpath) / name
                # Do not follow symlinked files found while walking:
                # a repository must not make the scanner read files
                # outside the tree being scanned.
                if fpath.is_symlink():
                    continue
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
                if fresh(fpath):
                    yield fpath, rel


def scan_paths(paths, excludes=(), max_size: int = 2_000_000,
               entropy: bool = True,
               entropy_threshold: float = 4.5) -> ScanResult:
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
            result.findings.extend(scan_line(
                line, rel, i, entropy=entropy,
                entropy_threshold=entropy_threshold))
    return result


def _scan_diff(diff_text: str, source: str, entropy: bool = True,
               entropy_threshold: float = 4.5) -> ScanResult:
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
        elif line.startswith("+") and not line.startswith("+++ "):
            # An added line whose content starts with "++" also starts
            # with "+++"; only "+++ " (with a space) is a file header.
            lineno += 1
            result.lines_scanned += 1
            result.findings.extend(
                scan_line(line[1:], current_file, lineno, source=source,
                          entropy=entropy,
                          entropy_threshold=entropy_threshold))
        elif line.startswith("\\"):
            pass  # "\ No newline at end of file" is not a content line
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


def scan_staged(cwd: str = ".", entropy: bool = True,
                entropy_threshold: float = 4.5) -> ScanResult:
    diff = _git(["diff", "--cached", "-U0", "--no-color"], cwd)
    return _scan_diff(diff, "staged", entropy, entropy_threshold)


def scan_git_history(cwd: str = ".", entropy: bool = True,
                     max_commits: int = 500,
                     entropy_threshold: float = 4.5) -> ScanResult:
    if max_commits < 1:
        raise ValueError("max_commits must be at least 1")
    diff = _git(["log", "-p", "-U0", "--no-color", f"-{max_commits}", "--all"], cwd)
    result = _scan_diff(diff, "history", entropy, entropy_threshold)
    # Same secret in many commits: keep first occurrence per fingerprint.
    seen, unique = set(), []
    for f in result.findings:
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            unique.append(f)
    result.findings = unique
    return result


def install_pre_commit_hook(cwd: str = ".") -> Path:
    # --git-path hooks honours core.hooksPath, unlike --git-dir/hooks.
    hooks = Path(_git(["rev-parse", "--git-path", "hooks"], cwd).strip())
    if not hooks.is_absolute():
        hooks = Path(cwd) / hooks
    try:
        hooks.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise RuntimeError(
            f"cannot create hooks directory {hooks}: {exc}") from exc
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
