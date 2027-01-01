"""LeakLynx scanning engine: files, folders, staged changes, git history."""
from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import stat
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
    r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]*)\s*=\s*(.+?)\s*$")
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
        # Sanitised: the visible prefix/suffix of a secret must not
        # carry terminal escapes into a report.
        s = sanitize_text(self.secret)
        if len(s) <= 8:
            # Reveal nothing: 2 chars of a 3-8 char secret is most of it.
            return "••••"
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
    # Token characters that may belong to the same credential as a
    # partially captured secret. "=" is only masked on the right
    # (base64 padding), so "key=<secret>" keeps its context.
    left_chars = set(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/._-")
    right_chars = left_chars | {"="}
    for secret in sorted(secrets, key=len, reverse=True):
        if not secret:
            continue
        redaction = "••••" if len(secret) <= 8 else secret[:4] + "••••"
        # Mask the secret plus token characters directly adjacent to
        # it: a rule that captures only part of a longer token must
        # not leave the un-captured head/tail visible. Done with
        # find/expand, not a regex, so very long lines stay linear.
        parts = []
        start = 0
        while True:
            idx = text.find(secret, start)
            if idx == -1:
                parts.append(text[start:])
                break
            left = idx
            while left > start and text[left - 1] in left_chars:
                left -= 1
            right = idx + len(secret)
            while right < len(text) and text[right] in right_chars:
                right += 1
            parts.append(text[start:left])
            parts.append(redaction)
            start = right
        text = "".join(parts)
    return text[:160]


_SECRET_KEY_WORDS = (
    "secret", "token", "password", "passwd", "passphrase", "credential",
    "apikey", "api_key", "api-key", "access_key", "access-key", "accesskey",
    "private_key", "private-key", "privatekey", "encryption",
    "signing_key", "signingkey", "session_key",
)
# Keys that name or locate a secret rather than hold it, and words that
# merely contain a hint ("authors" contains "auth").
_NON_SECRET_SUFFIXES = (
    "name", "id", "url", "uri", "arn", "path", "file", "dir",
    "endpoint", "host", "version", "type", "provider", "header",
)


def _is_secret_key(key: str) -> bool:
    leaf = key.rsplit("/", 1)[-1].rsplit(".", 1)[-1].lower()
    if _ENV_PUBLIC_KEY.search(leaf):
        return False
    segments = [seg for seg in re.split(r"[_.\-]", leaf) if seg]
    if segments and segments[-1] in _NON_SECRET_SUFFIXES:
        return False
    if leaf.endswith(_NON_SECRET_SUFFIXES) and leaf not in _NON_SECRET_SUFFIXES:
        return False  # camelCase: secretName, apiKeyId, tokenUrl
    if any(word in leaf for word in _SECRET_KEY_WORDS):
        return True
    # Segment match only, so "passport_number" stays clean while
    # "db_pass" is caught.
    return any(seg in ("auth", "authentication", "authorization", "pwd",
                       "pass", "passwd", "passphrase")
               for seg in segments)


def _is_env_file(file: str) -> bool:
    name = file.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def _env_secret(line: str):
    """Return the value of a secret-looking KEY=value in a .env line."""
    m = _ENV_LINE.match(line)
    if not m:
        return None
    key, value = m.group(1), m.group(2).strip()
    if not _is_secret_key(key):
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


_CONFIG_EXTS = {
    ".ini", ".cfg", ".conf", ".config", ".properties", ".yaml", ".yml",
    ".toml", ".tfvars", ".npmrc", ".pypirc",
}
_CONFIG_NAMES = {"credentials", ".npmrc", ".pypirc"}
_CONFIG_LINE = re.compile(
    r"^\s*(?:[-*]\s*)?['\"]?([A-Za-z0-9_.\-/]+)['\"]?\s*[:=]\s*(.+?)\s*$")


def _is_config_file(file: str) -> bool:
    name = file.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if name in _CONFIG_NAMES:
        return True
    return any(name.endswith(ext) for ext in _CONFIG_EXTS)


def _config_secret(line: str):
    """Return an unquoted secret value from a config-file line.

    INI, YAML, TOML, properties and AWS credentials files store
    ``key = value`` / ``key: value`` without quotes, which the
    quoted-string generic rule cannot see.
    """
    stripped = line.strip()
    if not stripped or stripped.startswith(("#", ";")):
        return None
    if "_authToken=" in line:  # .npmrc registry auth line
        value = line.split("_authToken=", 1)[1].strip().strip("'\"")
        if len(value) >= 8 and not is_placeholder(value) and "${" not in value:
            return value
        return None
    m = _CONFIG_LINE.match(line)
    if not m:
        return None
    key, value = m.group(1), m.group(2).strip()
    if not _is_secret_key(key):
        return None
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return None  # quoted values are covered by generic-assignment
    if value[:1] in "[{":  # structured value, not a literal secret
        return None
    value = value.split(" #", 1)[0].split(" ;", 1)[0].strip().rstrip(",")
    if len(value) < 8 or is_placeholder(value):
        return None
    if ("${" in value or "{{" in value or _ENV_VAR_REF.match(value)
            or value.startswith(("$ANSIBLE_VAULT", "!vault", "vault:"))):
        return None  # reference or encrypted vault value, not a literal
    if "://" in value and " " not in value:
        return None  # bare URL; embedded passwords have their own rules
    if value.lower() in ("true", "false", "null", "none", "yes", "no"):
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
    if _is_config_file(file) and not _is_env_file(file):
        value = _config_secret(line)
        if value and not any(value in s or s in value for s in seen_secrets):
            seen_secrets.add(value)
            pending.append((
                "config-secret", "Secret in config file", "high", value,
                "A secret-looking setting holds a literal unquoted value "
                "in a config file. Move it to an environment variable or "
                "secrets manager and rotate it if it was ever committed."))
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


def iter_files(paths, excludes, max_size: int, exclude_paths=()):
    seen: set[str] = set()  # resolved paths, so overlaps scan once
    excluded_resolved = set()
    for item in exclude_paths:
        try:
            excluded_resolved.add(str(Path(item).resolve()))
        except OSError:
            excluded_resolved.add(str(Path(item).absolute()))

    def fresh(path: Path) -> bool:
        try:
            key = str(path.resolve())
        except OSError:
            key = str(path.absolute())
        if key in seen or key in excluded_resolved:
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
                st = path.stat()
                if not stat.S_ISREG(st.st_mode) or st.st_size > max_size:
                    continue
            except OSError:
                continue
            if fresh(path):
                yield path, path.name
            continue
        if not path.is_dir():
            if os.path.lexists(path):
                # FIFO/socket/device: reading it could block forever.
                raise OSError(f"not a regular file or folder: {raw}")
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
                    st = fpath.stat()
                    # Skip FIFOs/sockets/devices: read_bytes() on a
                    # FIFO blocks forever and hangs the whole scan.
                    if not stat.S_ISREG(st.st_mode) or st.st_size > max_size:
                        continue
                except OSError:
                    continue
                if fresh(fpath):
                    yield fpath, rel


def _decode_text(data: bytes):
    """Decode a file's bytes, honouring UTF-8/16/32 BOMs.

    Windows tools often save .ini/.env/config files as UTF-16; decoding
    those as UTF-8 with errors ignored would silently miss every
    secret in them. Returns None for binary data.
    """
    for bom, encoding in ((b"\xff\xfe\x00\x00", "utf-32"),
                          (b"\x00\x00\xfe\xff", "utf-32"),
                          (b"\xff\xfe", "utf-16"),
                          (b"\xfe\xff", "utf-16"),
                          (b"\xef\xbb\xbf", "utf-8-sig")):
        if data.startswith(bom):
            return data.decode(encoding, errors="ignore")
    sample = data[:4096]
    if b"\x00" in sample:
        # BOM-less UTF-16: NULs sit almost entirely on one byte parity.
        even_nuls = sample[0::2].count(0)
        odd_nuls = sample[1::2].count(0)
        pairs = max(len(sample) // 2, 1)
        if odd_nuls > pairs * 0.3 and even_nuls < pairs * 0.05:
            return data.decode("utf-16-le", errors="ignore")
        if even_nuls > pairs * 0.3 and odd_nuls < pairs * 0.05:
            return data.decode("utf-16-be", errors="ignore")
        return None  # binary
    return data.decode("utf-8", errors="ignore")


def scan_paths(paths, excludes=(), max_size: int = 2_000_000,
               entropy: bool = True,
               entropy_threshold: float = 4.5,
               exclude_paths=()) -> ScanResult:
    result = ScanResult()
    for fpath, rel in iter_files(paths, list(excludes), max_size,
                                 exclude_paths=exclude_paths):
        try:
            # Cap the read: a file that grows after the size check
            # must not load unbounded data into memory.
            with fpath.open("rb") as fh:
                data = fh.read(max_size + 1)
        except OSError:
            continue
        if len(data) > max_size:
            continue
        text = _decode_text(data)
        if text is None:  # binary
            continue
        result.files_scanned += 1
        for i, line in enumerate(text.splitlines(), 1):
            result.lines_scanned += 1
            result.findings.extend(scan_line(
                line, rel, i, entropy=entropy,
                entropy_threshold=entropy_threshold))
    return result


# Public alias for callers that decode piped input the same way files
# are decoded (UTF-16/32 BOMs honoured, binary returns None).
decode_text = _decode_text


def scan_text(text: str, filename: str = "stdin.txt",
              source: str = "stdin", entropy: bool = True,
              entropy_threshold: float = 4.5) -> ScanResult:
    """Scan text piped in (``--stdin``) without writing a temp file."""
    result = ScanResult(files_scanned=1)
    for i, line in enumerate(text.splitlines(), 1):
        result.lines_scanned += 1
        result.findings.extend(scan_line(
            line, filename, i, source=source, entropy=entropy,
            entropy_threshold=entropy_threshold))
    return result


def _diff_path(header: str):
    """Extract the new-file path from a ``+++`` diff header.

    Handles plain paths (including spaces), ``/dev/null`` for deleted
    files, and git's C-style quoted paths for non-ASCII names, e.g.
    ``+++ "b/caf\\303\\251.py"``.
    """
    rest = header[4:].strip()
    if rest == "/dev/null":
        return None
    if rest.startswith('"'):
        raw = bytearray()
        i = 1
        while i < len(rest) and rest[i] != '"':
            ch = rest[i]
            if ch == "\\" and i + 1 < len(rest):
                nxt = rest[i + 1]
                if nxt in "01234567":
                    j = i + 1
                    digits = ""
                    while j < len(rest) and len(digits) < 3 and rest[j] in "01234567":
                        digits += rest[j]
                        j += 1
                    raw.append(int(digits, 8) & 0xFF)
                    i = j
                    continue
                raw.extend({"n": b"\n", "t": b"\t"}.get(
                    nxt, nxt.encode("utf-8", "ignore")))
                i += 2
                continue
            raw.extend(ch.encode("utf-8", "ignore"))
            i += 1
        path = raw.decode("utf-8", "ignore")
    else:
        path = rest.split("\t", 1)[0]
    return path[2:] if path.startswith("b/") else path


def _scan_diff(diff_text: str, source: str, entropy: bool = True,
               entropy_threshold: float = 4.5, excludes=()) -> ScanResult:
    result = ScanResult()
    current_file = "?"
    lineno = 0
    seen_files = set()
    in_hunk = False
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            in_hunk = False
            current_file = "?"
        elif line.startswith("@@"):
            in_hunk = True
            try:
                lineno = int(line.split("+")[1].split(",")[0].split(" ")[0]) - 1
            except (IndexError, ValueError):
                lineno = 0
        elif not in_hunk and line.startswith("+++ "):
            path = _diff_path(line)
            current_file = path if path is not None else "?"
            if path is not None and not _ignored(path, list(excludes)):
                seen_files.add(path)
        elif line.startswith("+") and (in_hunk or not line.startswith("+++ ")):
            # An added line whose content starts with "++" also starts
            # with "+++"; only a header outside a hunk is a file header.
            lineno += 1
            if current_file != "?" and _ignored(current_file, list(excludes)):
                continue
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
    try:
        proc = subprocess.run(["git"] + args, cwd=cwd, capture_output=True,
                              text=True, errors="ignore", timeout=300)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"git command timed out after 300s: git {' '.join(args[:2])}"
        ) from exc
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "git command failed")
    return proc.stdout


def scan_staged(cwd: str = ".", entropy: bool = True,
                entropy_threshold: float = 4.5, excludes=()) -> ScanResult:
    diff = _git(["diff", "--cached", "-U0", "--no-color"], cwd)
    return _scan_diff(diff, "staged", entropy, entropy_threshold,
                      excludes=excludes)


def scan_git_history(cwd: str = ".", entropy: bool = True,
                     max_commits: int = 500,
                     entropy_threshold: float = 4.5,
                     excludes=()) -> ScanResult:
    if max_commits < 1:
        raise ValueError("max_commits must be at least 1")
    diff = _git(["log", "-p", "-U0", "--no-color", f"-{max_commits}", "--all"], cwd)
    result = _scan_diff(diff, "history", entropy, entropy_threshold,
                        excludes=excludes)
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
    # Prefer the console entry point, fall back to python3 (plain
    # "python" does not exist on many Linux systems and would block
    # every commit).
    script = (
        "#!/bin/sh\n"
        "# LeakLynx pre-commit hook: block commits containing secrets\n"
        "if command -v leaklynx >/dev/null 2>&1; then\n"
        "  exec leaklynx --staged --fail-on high --quiet --no-color\n"
        "fi\n"
        "exec python3 -m leaklynx --staged --fail-on high --quiet --no-color\n"
    )
    if hook.exists():
        existing = hook.read_text(errors="ignore")
        lines = [line.strip() for line in existing.splitlines()
                 if line.strip()]
        # Only overwrite a hook that is exactly a previous LeakLynx
        # hook; a combined hook with other checks must be preserved.
        ours = "# LeakLynx pre-commit hook" in existing and all(
            line.startswith(("#!", "# LeakLynx", "if command -v leaklynx",
                             "exec leaklynx", "exec python3 -m leaklynx",
                             "python -m leaklynx"))
            or line == "fi"
            for line in lines)
        if not ours:
            raise RuntimeError(
                f"existing pre-commit hook found at {hook}; not "
                "overwriting. Merge this line into it manually: "
                "leaklynx --staged --fail-on high")
    hook.write_text(script)
    hook.chmod(0o755)
    return hook
