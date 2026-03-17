# sensitive-guard

Pre-commit hook powered by [TruffleHog](https://github.com/trufflesecurity/trufflehog) (800+ secret detectors) with automatic anonymization of sensitive data and PII.

## What It Does

**sensitive-guard** scans your staged files before every commit to detect:

- **Credentials** — API keys, AWS secrets, tokens, passwords, private keys (via TruffleHog)
- **PII** — email addresses, credit card numbers, IP addresses, customer names (via regex engine)

Depending on the configured mode, it can:

| Mode | Behavior |
|------|----------|
| `anonymize` | Replace secrets with placeholders and allow the commit *(default)* |
| `block` | Report findings and prevent the commit |
| `warn` | Print a warning but allow the commit unchanged |

## Installation

This project is a [Claude skill](https://docs.anthropic.com/en/docs/claude-code/skills). To install it in a repository:

```
/sensitive-guard install
```

Or manually:

1. Copy `.sensitive-guard/runner.py` and `.sensitive-guard/config.json` into your repo
2. Set up the pre-commit hook (see `SKILL.md` §7)
3. TruffleHog binary will auto-download on first run

### Requirements

- **Python 3.8+** (stdlib only — no external packages)
- **Git** repository

## Usage

```bash
# Pre-commit hook (runs automatically on git commit)
python .sensitive-guard/runner.py

# Scan all tracked files (read-only)
python .sensitive-guard/runner.py scan

# Show current configuration
python .sensitive-guard/runner.py status

# Preview detections without modifying files
python .sensitive-guard/runner.py --dry-run

# Run self-test
python .sensitive-guard/runner.py --self-test

# Show help
python .sensitive-guard/runner.py --help
```

## Configuration

Edit `.sensitive-guard/config.json` to customize:

- **Mode** — `block`, `anonymize`, or `warn`
- **Include/exclude patterns** — control which files are scanned
- **PII patterns** — enable/disable email, credit card, IP, customer name detection
- **Whitelist** — values to ignore (e.g. `test@test.com`)
- **Custom patterns** — add your own regex patterns
- **TruffleHog options** — include/exclude specific detectors, only-verified mode

See `templates/config.json` for the full default configuration.

## Project Structure

```
sensitive-guard/
├── SKILL.md         # AI skill definition (installation workflow)
├── runner.py        # Self-contained Python runner (copied into target repos)
├── patterns.md      # Authoritative pattern catalog with test cases
├── adapters.md      # Runtime adapter specs (Python, Node, Ruby, Go, etc.)
└── templates/
    └── config.json  # Default configuration template
```

## How It Works

1. **Pre-commit hook** triggers `runner.py`
2. **TruffleHog** scans staged changes for 800+ credential patterns with active verification
3. **PII engine** supplements with regex patterns for emails, credit cards, IPs, names
4. **Detections are merged** and deduplicated
5. Based on mode: files are anonymized, the commit is blocked, or a warning is shown
6. **Audit log** records metadata (never the actual secret values)

## License

MIT
