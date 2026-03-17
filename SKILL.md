---
name: sensitive-guard
description: >
  Pre-commit hook powered by TruffleHog (800+ secret detectors) with automatic
  anonymization of sensitive data and PII. Generates a self-contained Python runner
  per project. Re-invoke with /sensitive-guard fix to diagnose and repair issues.
argument-hint: "[install|scan|status|uninstall|fix] [--mode block|anonymize|warn]"
allowed-tools: Read, Write, Edit, Bash, Glob, Grep
---

# sensitive-guard v2.0

You are implementing `sensitive-guard`, a pre-commit hook system that combines
**TruffleHog** (800+ credential detectors with active verification) and
**PII regex scanning** (emails, credit cards, IPs, names) to detect and anonymize
sensitive data before it reaches a git repository.

The runner is a self-contained Python 3.8+ script (stdlib-only) that you copy into
each project. Follow every section precisely and in order.

---

## 1. Parse Arguments

$ARGUMENTS may contain:
- A command: `install` (default), `scan`, `status`, `uninstall`, `fix`
- A flag: `--mode block|anonymize|warn` (overrides config)

If no argument is given, treat as `install`.

---

## 2. Prerequisites

### 2.1 Git repository

Run: `git rev-parse --show-toplevel`

If it fails, ask the user:
> "This directory is not a git repository. Initialize it now with `git init`? (y/n)"

Store the repo root path. All relative paths are relative to it.

### 2.2 Python availability

Run: `python3 --version` (or `python --version` on Windows).
Require Python 3.8+. If not found, inform the user and stop.

### 2.3 Existing hook

Check if `.git/hooks/pre-commit` exists and is non-empty.
If it does, read its content and warn the user:
> "A pre-commit hook already exists. sensitive-guard will append its block. Continue? (y/n)"

---

## 3. File Structure to Create

```
<repo-root>/
├── .git/hooks/pre-commit              # Shell entry point
├── .sensitive-guard/
│   ├── config.json                    # User-editable configuration
│   ├── runner.py                      # Self-contained Python runner
│   ├── bin/
│   │   ├── trufflehog[.exe]           # Downloaded binary
│   │   └── version.json               # Version + last check timestamp
│   └── audit/
│       └── .gitkeep
└── .gitignore                         # Modified: add bin/ and audit/
```

Do NOT overwrite existing files unless the user passes `--force`.

---

## 4. Install the Runner

The runner already exists as a complete Python script in the sensitive-guard
project source. Copy it to the target repository:

1. Locate `runner.py` in the same directory as this SKILL.md file.
2. Copy it to `<repo-root>/.sensitive-guard/runner.py`.

If `runner.py` is not available locally (e.g. the skill is invoked standalone),
you MUST generate it following the **Runner Specification** in Section 9.

---

## 5. Install Configuration

Copy `templates/config.json` to `<repo-root>/.sensitive-guard/config.json`.

If the user specified `--mode`, update the `"mode"` field in the copied config.

Explain to the user:
- `mode: "block"` — stops the commit if secrets are found (strict).
- `mode: "anonymize"` — replaces secrets with placeholders and allows the commit (default).
- `mode: "warn"` — prints a warning but does not block or modify (permissive).

---

## 6. Download TruffleHog

Detect the current platform and download the correct TruffleHog binary:

| OS      | Arch   | Asset pattern                              |
|---------|--------|--------------------------------------------|
| Windows | amd64  | `trufflehog_{ver}_windows_amd64.tar.gz`    |
| macOS   | amd64  | `trufflehog_{ver}_darwin_amd64.tar.gz`     |
| macOS   | arm64  | `trufflehog_{ver}_darwin_arm64.tar.gz`     |
| Linux   | amd64  | `trufflehog_{ver}_linux_amd64.tar.gz`      |
| Linux   | arm64  | `trufflehog_{ver}_linux_arm64.tar.gz`      |

Steps:
1. Query `https://api.github.com/repos/trufflesecurity/trufflehog/releases/latest`
2. Find the matching asset for the platform.
3. Download and extract using the runner's built-in download function:
   ```bash
   python3 .sensitive-guard/runner.py --self-test
   ```
   The `--self-test` command triggers TruffleHog download if missing.

Alternatively, use `curl` or `Invoke-WebRequest` directly:
```bash
# Example for Linux amd64:
curl -sSfL "https://github.com/trufflesecurity/trufflehog/releases/download/v3.x.x/trufflehog_3.x.x_linux_amd64.tar.gz" \
  | tar -xzf - -C .sensitive-guard/bin/ trufflehog
chmod 755 .sensitive-guard/bin/trufflehog
```

Write `.sensitive-guard/bin/version.json`:
```json
{"version": "3.x.x", "lastCheck": "<ISO8601 now>"}
```

---

## 7. Create `.git/hooks/pre-commit`

Write the following content. Set permissions to 755 (`chmod 755`).

```sh
#!/usr/bin/env sh
# >>> sensitive-guard
set -e
REPO_ROOT="$(git rev-parse --show-toplevel)"
if command -v python3 >/dev/null 2>&1; then
    python3 "$REPO_ROOT/.sensitive-guard/runner.py" "$@"
elif command -v python >/dev/null 2>&1; then
    python "$REPO_ROOT/.sensitive-guard/runner.py" "$@"
else
    echo "[sensitive-guard] Error: Python 3 is required but not found in PATH."
    exit 1
fi
# <<< sensitive-guard
```

If a hook already exists:
- If it contains `# >>> sensitive-guard`: replace the block between markers.
- Otherwise: append the block at the end.

---

## 8. Modify `.gitignore`

Add the following lines if not already present:

```
# sensitive-guard
.sensitive-guard/bin/
.sensitive-guard/audit/
```

---

## 9. Runner Specification

The runner (`runner.py`) is a self-contained Python 3.8+ script (~1300 lines).
It uses ONLY the standard library. Its complete source is in `runner.py` at the
project root.

### 9.1 Architecture

```
main()
  ├── parse subcommand (hook | scan | status | --self-test | --dry-run)
  ├── --help / --version (exit early, no repo needed)
  ├── find_repo_root()
  ├── load_config()
  ├── check_and_update_trufflehog()    # Auto-update weekly
  ├── get_staged_files()               # git diff --cached
  ├── filter_files()                   # include/exclude/size
  │
  ├── Phase A: TruffleHog scan         # 800+ detectors, NDJSON output
  │   ├── HEAD exists?
  │   │   ├── Yes: trufflehog git file://. --since-commit HEAD --json
  │   │   └── No:  trufflehog filesystem --directory=. --json
  │   └── Parse NDJSON → list[detection]
  │
  ├── Phase B: PII scan                # email, creditCard, ipAddress, customerName
  │   └── Regex on staged content (git show :file)
  │
  ├── Phase C: Merge                   # Dedup by (file, line, raw)
  │
  └── Mode action:
      ├── anonymize: read STAGED → replace → write disk → git add → exit 0
      ├── block: report → exit 1
      ├── warn: report → exit 0
      └── --dry-run: report only, no writes → exit 0
```

### 9.2 Key design decisions

- **Always reads staged content** (`git show :filepath`), not working directory.
- **Anonymization writes to working directory** then re-stages with `git add`.
- **Replacements in reverse order** of position to avoid index drift.
- **TruffleHog auto-updates weekly** (configurable via `updatePolicy.checkIntervalDays`).
- **First commit (no HEAD)**: TruffleHog uses `filesystem` mode instead of `git` mode.
- **Windows paths**: all paths from TruffleHog JSON are normalized with `.replace('/', os.sep)`.
- **Never blocks commit on internal error**: global try/except exits 0 with warning.
- **Audit log never contains secret values**: only metadata (file, line, type, source).

### 9.3 Detection object

```python
{
    "file": str,           # Relative path
    "line": int,           # 1-based line number
    "raw": str,            # Matched value (INTERNAL — never log)
    "detector": str,       # TruffleHog detector name or PII pattern name
    "verified": bool,      # TruffleHog verification result
    "source": str,         # "trufflehog" or "pii"
    "description": str,    # Human-readable description
}
```

### 9.4 Placeholder table

| Source     | Type           | Placeholder                              |
|------------|----------------|------------------------------------------|
| TruffleHog | (any detector) | `***REDACTED_{DETECTOR_NAME}***`         |
| PII        | email          | `user_{hash4(local)}@***REDACTED***.com` |
| PII        | creditCard     | `***REDACTED_CC***`                      |
| PII        | ipAddress      | `***REDACTED_IP***`                      |
| PII        | customerName   | `user_{hash4(name)}`                     |
| PII        | custom         | Value from `customPatterns[i].placeholder`|

### 9.5 hash4 algorithm

```python
def hash4(value: str) -> str:
    h = 0
    for c in value:
        h = (h * 31 + ord(c)) & 0xFFFFFFFF
    return int_to_base36(h)[:4]
```

Deterministic, non-cryptographic 4-char base-36 hash. Same input always produces
the same placeholder, enabling cross-file reference consistency.

### 9.6 PII patterns (supplementary to TruffleHog)

These patterns cover data types TruffleHog does not scan for:

| Pattern      | Regex                                                    | Default | Luhn |
|--------------|----------------------------------------------------------|---------|------|
| email        | `\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`  | enabled | no   |
| creditCard   | Visa/MC/Amex(15-digit)/Discover format                   | enabled | yes  |
| ipAddress    | `\b(\d{1,3}\.){3}\d{1,3}\b` with range validation       | disabled| no   |
| customerName | `"name": "First Last"` in JSON/YAML                      | disabled| no   |

Patterns covered by TruffleHog (apiKey, awsKey, awsSecret, bearerToken,
privateKey, password, secret) are skipped in PII scan to avoid duplication.

### 9.7 Report format

```
[sensitive-guard] ANONYMIZE: 3 detection(s) in 2 file(s):

  src/config.js:
    Line 5: [AWS] (TH)(verified) AWS detected by TruffleHog
    Line 12: [email] (PII) Email address

  .env:
    Line 3: [Stripe] (TH) Stripe detected by TruffleHog

  Data has been automatically anonymized and re-staged.
  Audit log: .sensitive-guard/audit/audit-2026-03-13.log
```

### 9.8 Audit log format (NDJSON)

```json
{"timestamp":"ISO8601","file":"path","line":1,"type":"AWS","source":"trufflehog","verified":true,"description":"..."}
```

The `raw` field is **deliberately absent**. Never log secret values.

---

## 10. `scan` Command

When $ARGUMENTS starts with `scan`:

Run: `python3 .sensitive-guard/runner.py scan`

This scans ALL tracked files (`git ls-files`) using TruffleHog filesystem mode
and PII regex patterns. Read-only: no files modified, no audit logs. Exit 0.

---

## 11. `status` Command

When $ARGUMENTS starts with `status`:

Run: `python3 .sensitive-guard/runner.py status`

Output:
```
sensitive-guard status
========================================
  Hook installed : yes / no
  Mode           : block | anonymize | warn
  TruffleHog     : v3.x.x (last check: YYYY-MM-DD)
  Audit log      : enabled / disabled -> .sensitive-guard/audit/
  PII patterns   : N enabled, M disabled
  Config file    : .sensitive-guard/config.json
```

---

## 12. `uninstall` Command

When $ARGUMENTS starts with `uninstall`:

1. Ask: "This will remove .sensitive-guard/ and the pre-commit hook. Continue? (y/n)"
2. Remove the `# >>> sensitive-guard` ... `# <<< sensitive-guard` block from the hook.
3. If the hook is now empty, delete `.git/hooks/pre-commit`.
4. Delete `.sensitive-guard/` but **preserve** `.sensitive-guard/audit/`.
5. Print confirmation.

---

## 13. `fix` Command (Self-Healing)

When $ARGUMENTS starts with `fix`:

This is the self-healing workflow. You (Claude) diagnose and repair the runner.

1. Read `.sensitive-guard/runner.py`.
2. Ask the user to paste the error, or run the runner and capture stderr:
   ```bash
   python3 .sensitive-guard/runner.py --self-test 2>&1
   ```
3. Diagnose the root cause. Common issues:
   - **TruffleHog JSON format changed**: update `parse_trufflehog_detection()`.
   - **New edge case** (encoding, binary file, symlink): add handling.
   - **Path issue** (Windows/macOS): fix normalization.
   - **Python compatibility**: adjust for the user's Python version.
   - **Regex false positive**: adjust pattern or add to whitelist.
   - **TruffleHog binary issue** (macOS Gatekeeper, permissions): provide fix command.
4. Edit `runner.py` with the correction.
5. Run the self-test to verify: `python3 .sensitive-guard/runner.py --self-test`
6. Report to the user what changed and why.

---

## 14. Final Verification

After installation, run the self-test:

```bash
python3 .sensitive-guard/runner.py --self-test
```

This:
1. Creates `.sensitive-guard/.selftest` with a known email and AWS key.
2. Scans it with PII patterns and TruffleHog (if available).
3. Verifies at least 2 detections.
4. Cleans up the test file.
5. Reports: `[sensitive-guard] Self-test passed. 2/2 patterns detected.`

If the self-test fails, diagnose and fix the issue before proceeding.

---

## 15. Summary Output

After completing installation, print:

```
sensitive-guard v2.0 installed successfully
═══════════════════════════════════════════
Engine      : TruffleHog v3.x.x (800+ detectors) + PII regex
Mode        : <mode>
Hook        : .git/hooks/pre-commit
Config      : .sensitive-guard/config.json
Runner      : .sensitive-guard/runner.py
TruffleHog  : .sensitive-guard/bin/trufflehog
Audit logs  : .sensitive-guard/audit/
Auto-update : weekly (configurable)

Next steps:
  • Edit .sensitive-guard/config.json to customize patterns and whitelist.
  • Run /sensitive-guard scan to audit your existing codebase.
  • Run /sensitive-guard status to verify the installation at any time.
  • Run /sensitive-guard fix if the hook encounters any issues.
```
