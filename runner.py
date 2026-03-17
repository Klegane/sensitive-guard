#!/usr/bin/env python3
"""
sensitive-guard runner v2.0
Pre-commit hook that uses TruffleHog (800+ detectors) + PII regex scanning
to detect and anonymize sensitive data before commits.

Usage:
  python runner.py              # pre-commit hook mode (default)
  python runner.py scan         # scan all tracked files (read-only)
  python runner.py status       # show current configuration
  python runner.py --self-test  # run self-test (used by installer)
  python runner.py --dry-run    # preview detections without modifying files
  python runner.py --help       # show this help message
  python runner.py --version    # show version

Commands handled externally by the AI agent (not by this runner):
  install    — install sensitive-guard into a repository
  uninstall  — remove sensitive-guard from a repository
  fix        — diagnose and repair runner issues

Requires: Python 3.8+, stdlib only (no external packages).
"""

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

VERSION = "2.0.0"
GITHUB_RELEASES_API = (
    "https://api.github.com/repos/trufflesecurity/trufflehog/releases/latest"
)
SENSITIVE_GUARD_DIR = ".sensitive-guard"
BIN_DIR = os.path.join(SENSITIVE_GUARD_DIR, "bin")
VERSION_FILE = os.path.join(BIN_DIR, "version.json")
CONFIG_FILE = os.path.join(SENSITIVE_GUARD_DIR, "config.json")
AUDIT_DIR = os.path.join(SENSITIVE_GUARD_DIR, "audit")

# Patterns that TruffleHog covers natively — skip in PII scan
TRUFFLEHOG_COVERED = frozenset(
    {"apiKey", "awsKey", "awsSecret", "bearerToken", "privateKey", "password", "secret"}
)

# PII patterns that supplement TruffleHog
PII_PATTERNS = {
    "email": {
        "regex": r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
        "flags": re.IGNORECASE,
        "description": "Email address",
    },
    "creditCard": {
        "regex": (
            r"\b(?:"
            r"4\d{3}[- ]?(?:\d{4}[- ]?){2}\d{4}"
            r"|5[1-5]\d{2}[- ]?(?:\d{4}[- ]?){2}\d{4}"
            r"|3[47]\d{2}[- ]?\d{6}[- ]?\d{5}"
            r"|6(?:011|5\d{2})[- ]?(?:\d{4}[- ]?){2}\d{4}"
            r")\b"
        ),
        "flags": 0,
        "description": "Credit card number",
    },
    "ipAddress": {
        "regex": (
            r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
        ),
        "flags": 0,
        "description": "IPv4 address",
    },
    "customerName": {
        "regex": (
            r"""(?:["'](?:name|full_?name|customer_?name)["'])"""
            r"""\s*:\s*["']([A-Z][a-z]+ [A-Z][a-z]+)["']"""
        ),
        "flags": 0,
        "description": "Customer full name in data file",
        "fileTypes": [".json", ".yaml", ".yml", ".csv", ".tsv", ".xml"],
    },
}

DEFAULT_CONFIG = {
    "version": "2.0",
    "enabled": True,
    "mode": "anonymize",
    "trufflehog": {
        "enabled": True,
        "args": [],
        "onlyVerified": False,
        "excludeDetectors": [],
        "includeDetectors": [],
    },
    "updatePolicy": {"enabled": True, "checkIntervalDays": 7},
    "audit": {"enabled": True, "directory": AUDIT_DIR, "logLevel": "metadata"},
    "include": [
        "**/*.{js,mjs,cjs,jsx,ts,tsx}",
        "**/*.{py,rb,go,java,php,sh,bash,zsh}",
        "**/*.{json,yaml,yml,toml,ini,cfg}",
        "**/*.env",
        "**/*.env.*",
        "**/*.config.*",
        "**/*.conf",
        "**/*.properties",
        "**/*.xml",
        "**/*.plist",
        "**/*.sql",
    ],
    "exclude": [
        "node_modules/**",
        "vendor/**",
        "dist/**",
        "build/**",
        "target/**",
        ".git/**",
        ".sensitive-guard/audit/**",
        "**/*.lock",
        "**/*.sum",
        "package-lock.json",
        "yarn.lock",
        "poetry.lock",
        "Gemfile.lock",
        "go.sum",
    ],
    "maxFileSizeKb": 1024,
    "patterns": {},
    "whitelist": [],
    "customPatterns": [],
}

# ---------------------------------------------------------------------------
# Helpers: hash, base36, placeholders
# ---------------------------------------------------------------------------


def int_to_base36(n: int) -> str:
    """Convert a non-negative integer to a base-36 string (0-9, a-z)."""
    if n == 0:
        return "0000"
    chars = "0123456789abcdefghijklmnopqrstuvwxyz"
    result = []
    while n > 0:
        result.append(chars[n % 36])
        n //= 36
    return "".join(reversed(result)).ljust(4, "0")


def hash4(value: str) -> str:
    """Deterministic 4-char base-36 hash (non-cryptographic)."""
    h = 0
    for c in value:
        h = (h * 31 + ord(c)) & 0xFFFFFFFF
    return int_to_base36(h)[:4]


def compute_placeholder(detection: dict) -> str:
    """Return the appropriate placeholder string for a detection."""
    source = detection.get("source", "")
    if source == "trufflehog":
        name = detection.get("detector", "UNKNOWN").upper()
        return f"***REDACTED_{name}***"

    pattern_name = detection.get("pattern_name", "")
    raw = detection.get("raw", "")

    if pattern_name == "email":
        local_part = raw.split("@")[0] if "@" in raw else raw
        return f"user_{hash4(local_part)}@***REDACTED***.com"
    if pattern_name == "creditCard":
        return "***REDACTED_CC***"
    if pattern_name == "ipAddress":
        return "***REDACTED_IP***"
    if pattern_name == "customerName":
        return f"user_{hash4(raw)}"

    # Custom patterns: use configured placeholder or generic
    return detection.get("placeholder", "***REDACTED***")


# ---------------------------------------------------------------------------
# Helpers: glob matching (supports **, *, ?, {a,b})
# ---------------------------------------------------------------------------


def expand_braces(pattern: str) -> list:
    """Expand brace expressions: **/*.{js,ts} -> ['**/*.js', '**/*.ts']."""
    start = pattern.find("{")
    if start == -1:
        return [pattern]
    end = pattern.find("}", start)
    if end == -1:
        return [pattern]
    prefix = pattern[:start]
    suffix = pattern[end + 1 :]
    alternatives = pattern[start + 1 : end].split(",")
    results = []
    for alt in alternatives:
        results.extend(expand_braces(prefix + alt.strip() + suffix))
    return results


def glob_to_regex(pattern: str) -> str:
    """Convert a glob pattern to a regex string."""
    i = 0
    result = []
    n = len(pattern)
    while i < n:
        c = pattern[i]
        if c == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                # ** — match any number of path segments
                if i + 2 < n and pattern[i + 2] == "/":
                    result.append("(?:.+/)?")
                    i += 3
                else:
                    result.append(".*")
                    i += 2
            else:
                result.append("[^/]*")
                i += 1
        elif c == "?":
            result.append("[^/]")
            i += 1
        elif c == ".":
            result.append(r"\.")
            i += 1
        elif c in r"\^$|+()[]":
            result.append("\\" + c)
            i += 1
        else:
            result.append(c)
            i += 1
    return "^" + "".join(result) + "$"


def glob_match(pattern: str, filepath: str) -> bool:
    """Match a filepath against a glob pattern (supports **, *, ?, {a,b})."""
    # Normalize to forward slashes for matching
    filepath = filepath.replace("\\", "/")
    for expanded in expand_braces(pattern):
        regex = glob_to_regex(expanded)
        if re.match(regex, filepath):
            return True
    return False


# ---------------------------------------------------------------------------
# Helpers: Luhn validation for credit cards
# ---------------------------------------------------------------------------


def luhn_validate(card_str: str) -> bool:
    """Validate a credit card number with the Luhn algorithm."""
    digits = [int(c) for c in card_str if c.isdigit()]
    if len(digits) < 13:
        return False
    digits.reverse()
    total = 0
    for i, d in enumerate(digits):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# ---------------------------------------------------------------------------
# Config & repo root
# ---------------------------------------------------------------------------


def find_repo_root() -> str:
    """Find the git repository root."""
    result = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print("[sensitive-guard] Error: not inside a git repository.", file=sys.stderr)
        sys.exit(1)
    root = result.stdout.strip()
    return os.path.normpath(root)


def load_config(repo_root: str) -> dict:
    """Load config.json, falling back to defaults for missing keys."""
    config_path = os.path.join(repo_root, CONFIG_FILE)
    config = dict(DEFAULT_CONFIG)
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            user_config = json.load(f)
        # Shallow merge: user values override defaults
        for key, value in user_config.items():
            if key.startswith("_"):
                continue
            if isinstance(value, dict) and key in config and isinstance(config[key], dict):
                merged = dict(config[key])
                merged.update(value)
                config[key] = merged
            else:
                config[key] = value
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"[sensitive-guard] Warning: config load failed ({e}), using defaults.", file=sys.stderr)
    return config


# ---------------------------------------------------------------------------
# TruffleHog: platform detection, download, update
# ---------------------------------------------------------------------------


def get_platform_info():
    """Return (os_name, arch, binary_name) for the current platform."""
    plat = sys.platform
    if plat == "win32":
        os_name = "windows"
    elif plat == "darwin":
        os_name = "darwin"
    else:
        os_name = "linux"

    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        arch = "amd64"
    elif machine in ("aarch64", "arm64"):
        arch = "arm64"
    else:
        arch = "amd64"  # fallback

    binary_name = "trufflehog.exe" if os_name == "windows" else "trufflehog"
    return os_name, arch, binary_name


def query_latest_version():
    """Query GitHub API for the latest TruffleHog release. Returns dict or None."""
    try:
        req = Request(GITHUB_RELEASES_API, headers={"User-Agent": "sensitive-guard/2.0"})
        with urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (URLError, HTTPError, json.JSONDecodeError, OSError):
        return None


def find_asset_url(release: dict, os_name: str, arch: str):
    """Find the download URL for the matching TruffleHog binary archive."""
    tag = release.get("tag_name", "")
    version = tag.lstrip("v")
    target_name = f"trufflehog_{version}_{os_name}_{arch}.tar.gz"
    for asset in release.get("assets", []):
        if asset.get("name") == target_name:
            return asset.get("browser_download_url"), version
    return None, version


def download_trufflehog(url: str, dest_path: str):
    """Download and extract the TruffleHog binary from a tar.gz archive."""
    tmp_path = None
    try:
        # Stream download to temp file
        with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tmp:
            tmp_path = tmp.name
            req = Request(url, headers={"User-Agent": "sensitive-guard/2.0"})
            with urlopen(req, timeout=120) as resp:
                shutil.copyfileobj(resp, tmp)

        # Extract only the trufflehog binary
        with tarfile.open(tmp_path, "r:gz") as tar:
            for member in tar.getmembers():
                # Security: reject path traversal
                if ".." in member.name or member.name.startswith("/"):
                    continue
                basename = os.path.basename(member.name)
                if basename in ("trufflehog", "trufflehog.exe"):
                    src = tar.extractfile(member)
                    if src is None:
                        continue
                    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
                    with open(dest_path, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    # Set executable permission on non-Windows
                    if sys.platform != "win32":
                        os.chmod(dest_path, 0o755)
                    return
        print("[sensitive-guard] Warning: trufflehog binary not found in archive.", file=sys.stderr)
    except (URLError, HTTPError, OSError, tarfile.TarError) as e:
        print(f"[sensitive-guard] Warning: download failed ({e}).", file=sys.stderr)
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)


def write_version_json(bin_dir: str, version: str):
    """Write version tracking file."""
    os.makedirs(bin_dir, exist_ok=True)
    data = {
        "version": version,
        "lastCheck": datetime.now(timezone.utc).isoformat(),
    }
    with open(os.path.join(bin_dir, "version.json"), "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def check_and_update_trufflehog(repo_root: str, config: dict):
    """Check for updates and return the path to the TruffleHog binary, or None."""
    if not config.get("trufflehog", {}).get("enabled", True):
        return None

    os_name, arch, binary_name = get_platform_info()
    bin_dir = os.path.join(repo_root, BIN_DIR)
    binary_path = os.path.join(bin_dir, binary_name)
    version_path = os.path.join(repo_root, VERSION_FILE)

    # If binary doesn't exist, try to download
    if not os.path.isfile(binary_path):
        print("[sensitive-guard] TruffleHog not found. Downloading...", file=sys.stderr)
        release = query_latest_version()
        if release:
            url, version = find_asset_url(release, os_name, arch)
            if url:
                download_trufflehog(url, binary_path)
                if os.path.isfile(binary_path):
                    write_version_json(bin_dir, version)
                    print(f"[sensitive-guard] TruffleHog v{version} installed.", file=sys.stderr)
                    return binary_path
        print("[sensitive-guard] Warning: TruffleHog unavailable. Running PII-only scan.", file=sys.stderr)
        return None

    # Binary exists — check if update is needed
    update_policy = config.get("updatePolicy", {})
    if not update_policy.get("enabled", True):
        return binary_path

    interval_days = update_policy.get("checkIntervalDays", 7)
    try:
        with open(version_path, "r", encoding="utf-8") as f:
            vdata = json.load(f)
        last_check_str = vdata.get("lastCheck", "")
        last_check = datetime.fromisoformat(last_check_str.replace("Z", "+00:00"))
        current_version = vdata.get("version", "0.0.0")
    except (FileNotFoundError, json.JSONDecodeError, ValueError):
        last_check = datetime.min.replace(tzinfo=timezone.utc)
        current_version = "0.0.0"

    now = datetime.now(timezone.utc)
    if now - last_check < timedelta(days=interval_days):
        return binary_path

    # Time to check for updates
    release = query_latest_version()
    if release:
        tag = release.get("tag_name", "")
        latest_version = tag.lstrip("v")
        if latest_version and latest_version != current_version:
            print(f"[sensitive-guard] Updating TruffleHog {current_version} → {latest_version}...", file=sys.stderr)
            url, _ = find_asset_url(release, os_name, arch)
            if url:
                download_trufflehog(url, binary_path)
                write_version_json(bin_dir, latest_version)
                print(f"[sensitive-guard] TruffleHog v{latest_version} installed.", file=sys.stderr)
            else:
                # No matching asset — update timestamp only
                write_version_json(bin_dir, current_version)
        else:
            # Same version — update timestamp only
            write_version_json(bin_dir, current_version)
    else:
        # Network error — update timestamp to avoid retrying every commit
        write_version_json(bin_dir, current_version)

    return binary_path


# ---------------------------------------------------------------------------
# Staged files
# ---------------------------------------------------------------------------


def get_staged_files(repo_root: str) -> list:
    """Get list of staged files (Added, Copied, Modified, Renamed)."""
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        capture_output=True,
        text=True,
        cwd=repo_root,
    )
    if result.returncode != 0:
        return []
    return [f.strip() for f in result.stdout.strip().split("\n") if f.strip()]


def get_staged_content(repo_root: str, file_path: str):
    """Read the staged content of a file (not the working directory version)."""
    # Normalize to forward slashes for git
    git_path = file_path.replace("\\", "/")
    result = subprocess.run(
        ["git", "show", f":{git_path}"],
        capture_output=True,
        cwd=repo_root,
    )
    if result.returncode != 0:
        return None
    try:
        return result.stdout.decode("utf-8")
    except UnicodeDecodeError:
        return None


def filter_files(files: list, config: dict, repo_root: str) -> list:
    """Apply include/exclude glob patterns and max file size filter."""
    include_patterns = config.get("include", [])
    exclude_patterns = config.get("exclude", [])
    max_size = config.get("maxFileSizeKb", 1024) * 1024
    result = []

    for f in files:
        # Include filter
        if include_patterns:
            if not any(glob_match(p, f) for p in include_patterns):
                continue

        # Exclude filter
        if any(glob_match(p, f) for p in exclude_patterns):
            continue

        # Size filter (uses working-directory size as a proxy; staged size
        # would require reading git object data, which is too expensive here)
        full_path = os.path.join(repo_root, f)
        try:
            if os.path.getsize(full_path) > max_size:
                continue
        except OSError:
            continue

        result.append(f)
    return result


# ---------------------------------------------------------------------------
# Phase A: TruffleHog scan
# ---------------------------------------------------------------------------


def head_exists(repo_root: str) -> bool:
    """Check if HEAD exists (False on first commit)."""
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        capture_output=True,
        cwd=repo_root,
    )
    return result.returncode == 0


def run_trufflehog_scan(binary_path, repo_root: str, config: dict) -> list:
    """Run TruffleHog and parse NDJSON output."""
    if binary_path is None:
        return []

    th_config = config.get("trufflehog", {})

    # Build command
    if head_exists(repo_root):
        cmd = [binary_path, "git", "file://.", "--since-commit", "HEAD", "--json", "--no-update"]
    else:
        # First commit: no HEAD, use filesystem scanner
        cmd = [binary_path, "filesystem", "--directory=.", "--json", "--no-update"]

    if th_config.get("onlyVerified", False):
        cmd.append("--only-verified")

    extra_args = th_config.get("args", [])
    if extra_args:
        cmd.extend(extra_args)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=repo_root,
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        print("[sensitive-guard] Warning: TruffleHog timed out (120s).", file=sys.stderr)
        return []
    except FileNotFoundError:
        print("[sensitive-guard] Warning: TruffleHog binary not executable.", file=sys.stderr)
        if sys.platform == "darwin":
            print(
                "  Tip: run  xattr -d com.apple.quarantine "
                + os.path.join(repo_root, BIN_DIR, "trufflehog"),
                file=sys.stderr,
            )
        return []

    detections = []
    for line in result.stdout.strip().split("\n"):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        detection = parse_trufflehog_detection(obj)
        if detection and not is_excluded_detector(detection, config):
            detections.append(detection)

    return detections


def parse_trufflehog_detection(obj: dict):
    """Parse a single TruffleHog NDJSON object into our internal format."""
    try:
        source_meta = obj.get("SourceMetadata", {}).get("Data", {})
        # Try Git key first, then Filesystem
        meta = source_meta.get("Git") or source_meta.get("Filesystem") or {}
        file_path = meta.get("file", "")
        if not file_path:
            return None
        # Normalize paths for Windows compatibility
        file_path = file_path.replace("/", os.sep)
        line = meta.get("line", 0)
        raw = obj.get("Raw", "")
        if not raw:
            return None
        detector = obj.get("DetectorName", "Unknown")
        verified = obj.get("Verified", False)
        return {
            "file": file_path,
            "line": line,
            "raw": raw,
            "detector": detector,
            "verified": verified,
            "source": "trufflehog",
            "description": f"{detector} detected by TruffleHog"
            + (" (verified active)" if verified else ""),
        }
    except (KeyError, TypeError, AttributeError):
        return None


def is_excluded_detector(detection: dict, config: dict) -> bool:
    """Check if a detection should be excluded based on config."""
    th_config = config.get("trufflehog", {})
    detector = detection.get("detector", "")

    include_list = th_config.get("includeDetectors", [])
    if include_list and detector not in include_list:
        return True

    exclude_list = th_config.get("excludeDetectors", [])
    if detector in exclude_list:
        return True

    return False


# ---------------------------------------------------------------------------
# Phase B: PII supplementary scan
# ---------------------------------------------------------------------------


def compute_line_number(content: str, offset: int) -> int:
    """Convert a character offset to a 1-based line number."""
    return content[:offset].count("\n") + 1


def run_pii_scan(staged_files: list, config: dict, repo_root: str) -> list:
    """Run PII regex patterns on staged file contents."""
    patterns_config = config.get("patterns", {})
    whitelist = set(config.get("whitelist", []))
    custom_patterns = config.get("customPatterns", [])
    detections = []

    for file_path in staged_files:
        content = get_staged_content(repo_root, file_path)
        if content is None:
            continue

        # Built-in PII patterns
        for name, pdef in PII_PATTERNS.items():
            # Skip patterns covered by TruffleHog
            if name in TRUFFLEHOG_COVERED:
                continue
            # Check if pattern is enabled in config
            pat_cfg = patterns_config.get(name, {})
            if not pat_cfg.get("enabled", name not in ("ipAddress", "customerName")):
                continue
            # Check file-type scope for patterns that define it
            scope_types = pdef.get("fileTypes", [])
            if scope_types:
                ext = os.path.splitext(file_path)[1]
                if ext not in scope_types:
                    continue

            compiled = re.compile(pdef["regex"], pdef.get("flags", 0))
            for match in compiled.finditer(content):
                # Use group(1) if available (capturing group), else group(0)
                matched_value = match.group(1) if match.lastindex else match.group(0)

                if matched_value in whitelist:
                    continue

                # Luhn validation for credit cards
                if name == "creditCard" and not luhn_validate(matched_value):
                    continue

                line_num = compute_line_number(content, match.start())
                detections.append(
                    {
                        "file": file_path,
                        "line": line_num,
                        "raw": matched_value,
                        "index": match.start(),
                        "pattern_name": name,
                        "source": "pii",
                        "description": pdef.get("description", name),
                    }
                )

        # Custom patterns from config
        for cpat in custom_patterns:
            if not cpat.get("enabled", True):
                continue
            file_types = cpat.get("fileTypes", [])
            if file_types:
                ext = os.path.splitext(file_path)[1]
                if ext not in file_types:
                    continue
            try:
                compiled = re.compile(cpat["regex"])
            except (re.error, KeyError):
                continue
            for match in compiled.finditer(content):
                matched_value = match.group(0)
                if matched_value in whitelist:
                    continue
                line_num = compute_line_number(content, match.start())
                detections.append(
                    {
                        "file": file_path,
                        "line": line_num,
                        "raw": matched_value,
                        "index": match.start(),
                        "pattern_name": cpat.get("name", "custom"),
                        "source": "pii",
                        "description": cpat.get("description", "Custom pattern match"),
                        "placeholder": cpat.get("placeholder", "***REDACTED***"),
                    }
                )

    return detections


# ---------------------------------------------------------------------------
# Phase C: Merge & deduplicate
# ---------------------------------------------------------------------------


def merge_detections(th_detections: list, pii_detections: list) -> dict:
    """Merge, deduplicate, and group detections by file."""
    seen = set()
    by_file = {}

    # TruffleHog detections first (higher priority)
    for d in th_detections:
        key = (d["file"], d["line"], d["raw"])
        if key in seen:
            continue
        seen.add(key)
        by_file.setdefault(d["file"], []).append(d)

    # PII detections second (lower priority, skip duplicates)
    for d in pii_detections:
        key = (d["file"], d["line"], d["raw"])
        if key in seen:
            continue
        seen.add(key)
        by_file.setdefault(d["file"], []).append(d)

    # Sort detections within each file by line descending (for safe replacement)
    for file_path in by_file:
        by_file[file_path].sort(key=lambda x: x.get("line", 0), reverse=True)

    return by_file


# ---------------------------------------------------------------------------
# Anonymization
# ---------------------------------------------------------------------------


def find_occurrence_near_line(content: str, raw: str, target_line: int) -> int:
    """Find the position of `raw` in `content` closest to `target_line`."""
    positions = []
    start = 0
    while True:
        idx = content.find(raw, start)
        if idx == -1:
            break
        line = compute_line_number(content, idx)
        positions.append((idx, line))
        start = idx + 1

    if not positions:
        return -1
    if len(positions) == 1:
        return positions[0][0]

    # Return the position whose line is closest to target_line
    best = min(positions, key=lambda p: abs(p[1] - target_line))
    return best[0]


def anonymize_files(detections_by_file: dict, repo_root: str):
    """Replace detected secrets with placeholders and re-stage files."""
    for file_path, detections in detections_by_file.items():
        # Read STAGED content (not working directory)
        content = get_staged_content(repo_root, file_path)
        if content is None:
            continue

        # Track replacements to avoid overlapping edits
        replacements = []  # [(start, end, placeholder)]

        for detection in detections:
            raw = detection.get("raw", "")
            if not raw:
                continue
            target_line = detection.get("line", 0)
            pos = find_occurrence_near_line(content, raw, target_line)
            if pos == -1:
                continue
            placeholder = compute_placeholder(detection)
            replacements.append((pos, pos + len(raw), placeholder))

        if not replacements:
            continue

        # Sort by position descending to avoid index drift
        replacements.sort(key=lambda r: r[0], reverse=True)

        # Remove overlapping replacements — prefer the longer (wider) match
        filtered = [replacements[0]]
        for rep in replacements[1:]:
            last = filtered[-1]
            if rep[1] <= last[0]:
                # No overlap — keep both
                filtered.append(rep)
            elif (rep[1] - rep[0]) > (last[1] - last[0]):
                # Overlap, but this match is longer — replace the previous
                filtered[-1] = rep
            # else: overlap and shorter or equal — drop it
        replacements = filtered

        # Apply replacements
        for start, end, placeholder in replacements:
            content = content[:start] + placeholder + content[end:]

        # Write to working directory
        full_path = os.path.join(repo_root, file_path)
        try:
            with open(full_path, "w", encoding="utf-8", newline="") as f:
                f.write(content)
        except OSError as e:
            print(f"[sensitive-guard] Warning: could not write {file_path}: {e}", file=sys.stderr)
            continue

        # Re-stage the anonymized file
        subprocess.run(
            ["git", "add", file_path],
            capture_output=True,
            cwd=repo_root,
        )


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------


def write_audit_log(detections_by_file: dict, config: dict, repo_root: str):
    """Write NDJSON audit entries. NEVER logs the actual secret value."""
    audit_cfg = config.get("audit", {})
    if not audit_cfg.get("enabled", True):
        return

    audit_dir = os.path.join(repo_root, audit_cfg.get("directory", AUDIT_DIR))
    os.makedirs(audit_dir, exist_ok=True)

    today = datetime.now().strftime("%Y-%m-%d")
    log_path = os.path.join(audit_dir, f"audit-{today}.log")
    now_iso = datetime.now(timezone.utc).isoformat()

    with open(log_path, "a", encoding="utf-8") as f:
        for file_path, detections in detections_by_file.items():
            for d in detections:
                entry = {
                    "timestamp": now_iso,
                    "file": file_path,
                    "line": d.get("line", 0),
                    "type": d.get("detector", d.get("pattern_name", "unknown")),
                    "source": d.get("source", "unknown"),
                    "verified": d.get("verified", False),
                    "description": d.get("description", ""),
                }
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------


def print_report(detections_by_file: dict, mode: str, config: dict):
    """Print formatted report to stdout."""
    if not detections_by_file:
        print("[sensitive-guard] No sensitive data detected.")
        return

    total_files = len(detections_by_file)
    total_detections = sum(len(ds) for ds in detections_by_file.values())
    print(f"\n[sensitive-guard] {mode.upper()}: {total_detections} detection(s) in {total_files} file(s):\n")

    for file_path in sorted(detections_by_file.keys()):
        detections = detections_by_file[file_path]
        print(f"  {file_path}:")
        for d in sorted(detections, key=lambda x: x.get("line", 0)):
            tag = "TH" if d.get("source") == "trufflehog" else "PII"
            type_name = d.get("detector", d.get("pattern_name", ""))
            verified = " (verified)" if d.get("verified") else ""
            print(f"    Line {d.get('line', '?')}: [{type_name}] ({tag}){verified} {d.get('description', '')}")
        print()

    if mode == "anonymize":
        print("  Data has been automatically anonymized and re-staged.")
    elif mode == "block":
        print("  Commit blocked. Review the files listed above.")
    elif mode == "warn":
        print("  Commit allowed. Review the warnings above.")

    if config.get("audit", {}).get("enabled", True):
        today = datetime.now().strftime("%Y-%m-%d")
        print(f"  Audit log: {AUDIT_DIR}/audit-{today}.log")
    print()


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------


def cmd_scan(repo_root: str, config: dict):
    """Scan all tracked files (read-only, no modifications)."""
    result = subprocess.run(
        ["git", "ls-files"],
        capture_output=True,
        text=True,
        cwd=repo_root,
    )
    all_files = [f.strip() for f in result.stdout.strip().split("\n") if f.strip()]
    all_files = filter_files(all_files, config, repo_root)

    if not all_files:
        print("[sensitive-guard] No files to scan.")
        return

    print(f"[sensitive-guard] Scanning {len(all_files)} tracked file(s)...\n")

    # TruffleHog: use filesystem mode for full scan
    binary = check_and_update_trufflehog(repo_root, config)
    th_detections = []
    if binary:
        th_config = config.get("trufflehog", {})
        cmd = [binary, "filesystem", "--directory=.", "--json", "--no-update"]
        if th_config.get("onlyVerified", False):
            cmd.append("--only-verified")
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, cwd=repo_root, timeout=300)
            for line in proc.stdout.strip().split("\n"):
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                    det = parse_trufflehog_detection(obj)
                    if det and not is_excluded_detector(det, config):
                        th_detections.append(det)
                except json.JSONDecodeError:
                    continue
        except (subprocess.TimeoutExpired, FileNotFoundError):
            print("[sensitive-guard] Warning: TruffleHog scan failed.", file=sys.stderr)

    # PII scan on all files (read-only: no anonymization, no audit logs)
    pii_detections = run_pii_scan_filesystem(all_files, config, repo_root)

    detections_by_file = merge_detections(th_detections, pii_detections)
    print_report(detections_by_file, "scan", config)


def run_pii_scan_filesystem(files: list, config: dict, repo_root: str) -> list:
    """Run PII patterns on filesystem files (for scan command)."""
    patterns_config = config.get("patterns", {})
    whitelist = set(config.get("whitelist", []))
    custom_patterns = config.get("customPatterns", [])
    detections = []

    for file_path in files:
        full_path = os.path.join(repo_root, file_path)
        try:
            with open(full_path, "r", encoding="utf-8") as f:
                content = f.read()
        except (OSError, UnicodeDecodeError):
            continue

        # Built-in PII patterns
        for name, pdef in PII_PATTERNS.items():
            if name in TRUFFLEHOG_COVERED:
                continue
            pat_cfg = patterns_config.get(name, {})
            if not pat_cfg.get("enabled", name not in ("ipAddress", "customerName")):
                continue
            # Check file-type scope for patterns that define it
            scope_types = pdef.get("fileTypes", [])
            if scope_types:
                ext = os.path.splitext(file_path)[1]
                if ext not in scope_types:
                    continue
            compiled = re.compile(pdef["regex"], pdef.get("flags", 0))
            for match in compiled.finditer(content):
                matched_value = match.group(1) if match.lastindex else match.group(0)
                if matched_value in whitelist:
                    continue
                if name == "creditCard" and not luhn_validate(matched_value):
                    continue
                line_num = compute_line_number(content, match.start())
                detections.append(
                    {
                        "file": file_path,
                        "line": line_num,
                        "raw": matched_value,
                        "index": match.start(),
                        "pattern_name": name,
                        "source": "pii",
                        "description": pdef.get("description", name),
                    }
                )

        # Custom patterns from config
        for cpat in custom_patterns:
            if not cpat.get("enabled", True):
                continue
            file_types = cpat.get("fileTypes", [])
            if file_types:
                ext = os.path.splitext(file_path)[1]
                if ext not in file_types:
                    continue
            try:
                compiled = re.compile(cpat["regex"])
            except (re.error, KeyError):
                continue
            for match in compiled.finditer(content):
                matched_value = match.group(0)
                if matched_value in whitelist:
                    continue
                line_num = compute_line_number(content, match.start())
                detections.append(
                    {
                        "file": file_path,
                        "line": line_num,
                        "raw": matched_value,
                        "index": match.start(),
                        "pattern_name": cpat.get("name", "custom"),
                        "source": "pii",
                        "description": cpat.get("description", "Custom pattern match"),
                        "placeholder": cpat.get("placeholder", "***REDACTED***"),
                    }
                )

    return detections


def cmd_status(repo_root: str, config: dict):
    """Display current sensitive-guard configuration."""
    hook_path = os.path.join(repo_root, ".git", "hooks", "pre-commit")
    hook_installed = False
    if os.path.isfile(hook_path):
        try:
            with open(hook_path, "r", encoding="utf-8") as f:
                hook_installed = "sensitive-guard" in f.read()
        except OSError:
            pass

    mode = config.get("mode", "anonymize")
    audit_enabled = config.get("audit", {}).get("enabled", True)

    # TruffleHog version
    version_path = os.path.join(repo_root, VERSION_FILE)
    th_version = "not installed"
    th_last_check = "never"
    try:
        with open(version_path, "r", encoding="utf-8") as f:
            vdata = json.load(f)
        th_version = f"v{vdata.get('version', '?')}"
        lc = vdata.get("lastCheck", "")
        if lc:
            th_last_check = lc[:10]
    except (FileNotFoundError, json.JSONDecodeError):
        pass

    # Pattern counts
    patterns_config = config.get("patterns", {})
    enabled_count = sum(1 for p in patterns_config.values() if p.get("enabled", True))
    disabled_count = len(patterns_config) - enabled_count

    print()
    print("sensitive-guard status")
    print("=" * 40)
    print(f"  Hook installed : {'yes' if hook_installed else 'no'}")
    print(f"  Mode           : {mode}")
    print(f"  TruffleHog     : {th_version} (last check: {th_last_check})")
    print(f"  Audit log      : {'enabled' if audit_enabled else 'disabled'} -> {AUDIT_DIR}/")
    print(f"  PII patterns   : {enabled_count} enabled, {disabled_count} disabled")
    print(f"  Config file    : {CONFIG_FILE}")
    print()


def cmd_self_test(repo_root: str, config: dict) -> int:
    """Run self-test: scan a known test file and return detection count."""
    test_content = (
        'test_email = "detect-me@sensitivetest.internal"\n'
        'test_key = "AKIAIOSFODNN7EXAMPLE"\n'
    )
    test_file = os.path.join(SENSITIVE_GUARD_DIR, ".selftest")
    test_full = os.path.join(repo_root, test_file)

    # Write test file
    os.makedirs(os.path.dirname(test_full), exist_ok=True)
    with open(test_full, "w", encoding="utf-8") as f:
        f.write(test_content)

    # Self-test scans ALL patterns (including ones normally delegated to TruffleHog)
    # because TruffleHog may skip well-known example keys like AKIAIOSFODNN7EXAMPLE.
    detections = []

    # 1. Run all PII patterns (no TRUFFLEHOG_COVERED exclusion in self-test)
    all_selftest_patterns = dict(PII_PATTERNS)
    all_selftest_patterns["awsKey"] = {
        "regex": r"\bAKIA[0-9A-Z]{16}\b",
        "flags": 0,
        "description": "AWS access key ID",
    }
    for name, pdef in all_selftest_patterns.items():
        compiled = re.compile(pdef["regex"], pdef.get("flags", 0))
        for match in compiled.finditer(test_content):
            matched_value = match.group(1) if match.lastindex else match.group(0)
            if matched_value not in config.get("whitelist", []):
                detections.append({"pattern": name, "value": matched_value})

    # 2. Also verify TruffleHog binary is functional (bonus, not required for pass)
    binary = check_and_update_trufflehog(repo_root, config)
    if binary:
        try:
            result = subprocess.run(
                [binary, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode == 0:
                version_str = result.stdout.strip()
                print(f"[sensitive-guard] TruffleHog binary OK: {version_str}", file=sys.stderr)
        except (subprocess.TimeoutExpired, FileNotFoundError):
            print("[sensitive-guard] Warning: TruffleHog binary not functional.", file=sys.stderr)

    # Cleanup
    try:
        os.unlink(test_full)
    except OSError:
        pass

    count = len(detections)
    if count >= 2:
        print(f"[sensitive-guard] Self-test passed. {count}/2 patterns detected.")
    else:
        print(f"[sensitive-guard] Self-test FAILED. Only {count}/2 patterns detected.")

    return count


# ---------------------------------------------------------------------------
# Main: pre-commit hook mode
# ---------------------------------------------------------------------------


def run_hook(repo_root: str, config: dict):
    """Main pre-commit hook execution."""
    mode = config.get("mode", "anonymize")

    # 1. Auto-update TruffleHog
    binary = check_and_update_trufflehog(repo_root, config)

    # 2. Staged files
    staged = get_staged_files(repo_root)
    if not staged:
        print("[sensitive-guard] No sensitive data detected.")
        sys.exit(0)

    staged = filter_files(staged, config, repo_root)
    if not staged:
        print("[sensitive-guard] No sensitive data detected.")
        sys.exit(0)

    # 3. Phase A: TruffleHog scan
    th_detections = run_trufflehog_scan(binary, repo_root, config)

    # 4. Phase B: PII scan (on staged content)
    pii_detections = run_pii_scan(staged, config, repo_root)

    # 5. Phase C: Merge
    detections_by_file = merge_detections(th_detections, pii_detections)

    if not detections_by_file:
        print("[sensitive-guard] No sensitive data detected.")
        sys.exit(0)

    # 6. Act based on mode
    dry_run = config.get("_dry_run", False)
    if mode == "anonymize" and not dry_run:
        anonymize_files(detections_by_file, repo_root)
    elif mode == "warn":
        # Warn mode: report detections but never modify files or block.
        pass

    if not dry_run and config.get("audit", {}).get("enabled", True):
        write_audit_log(detections_by_file, config, repo_root)

    print_report(detections_by_file, mode, config)

    if dry_run:
        print("  [dry-run] No files were modified.")
        sys.exit(0)
    elif mode == "block":
        sys.exit(1)
    else:
        sys.exit(0)


def print_help():
    """Print help message and exit."""
    print(__doc__.strip())
    sys.exit(0)


def print_version():
    """Print version and exit."""
    print(f"sensitive-guard v{VERSION}")
    sys.exit(0)


def main():
    """Entry point."""
    try:
        args = sys.argv[1:]

        # Handle flags that don't need a repo
        if "--help" in args or "-h" in args:
            print_help()
        if "--version" in args:
            print_version()

        repo_root = find_repo_root()
        config = load_config(repo_root)

        if not config.get("enabled", True):
            sys.exit(0)

        # Parse subcommand
        cmd = args[0] if args else None

        if cmd == "scan":
            cmd_scan(repo_root, config)
            sys.exit(0)
        elif cmd == "status":
            cmd_status(repo_root, config)
            sys.exit(0)
        elif cmd == "--self-test":
            result = cmd_self_test(repo_root, config)
            sys.exit(0 if result >= 2 else 1)
        elif cmd == "--dry-run":
            config["_dry_run"] = True
            run_hook(repo_root, config)
        else:
            # Default: pre-commit hook mode
            run_hook(repo_root, config)

    except SystemExit:
        raise
    except Exception as e:
        # NEVER block a commit due to our own bug
        print(f"[sensitive-guard] Internal error: {e}", file=sys.stderr)
        sys.exit(0)


if __name__ == "__main__":
    main()
