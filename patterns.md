# sensitive-guard — Pattern Catalog

This file is the authoritative reference for all detection patterns.
Patterns are described in a runtime-agnostic format (PCRE-compatible regex).

---

## Pattern Format

Each pattern entry contains:
- **Regex**: PCRE-compatible. Implement as global (find all occurrences).
- **Placeholder**: Static string or a formula using `hash4(match)`.
- **Scope**: Which file types trigger this pattern (empty = all included files).
- **Rationale**: Why this pattern exists and what it targets.
- **Test cases**: Strings that MUST match and strings that MUST NOT match.

---

## hash4(value) — Deterministic Placeholder Hash

A non-cryptographic, deterministic 4-character base-36 hash.
Ensures the same input always produces the same placeholder (referential integrity).
Implementation sketch (language-agnostic):

```
hash = 0
for each character c in value:
    hash = (hash * 31 + codepoint(c)) mod (2^32)
return to_base36(abs(hash))[0:4]
```

Example: `hash4("john")` → `"k4j2"` (deterministic, not sensitive)

---

## Built-in Patterns

> [!IMPORTANT]
> Patterns 1 (`email`), 9 (`creditCard`), 10 (`ipAddress`), and 11 (`customerName`)
> are scanned by the **PII regex engine** in `runner.py`.
>
> Patterns 2–8 (`apiKey`, `awsKey`, `awsSecret`, `bearerToken`, `privateKey`,
> `password`, `secret`) are **handled natively by TruffleHog** with 800+ detectors
> and active verification. They are documented here as a reference only — the PII
> engine skips them at runtime (see `TRUFFLEHOG_COVERED` in `runner.py`).

### 1. `email`

```
Regex     : \b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b
Flags     : global, case-insensitive
Placeholder: user_<hash4(local_part)>@***REDACTED***.com
Scope     : all files
```

**Rationale**: Email addresses are PII in most jurisdictions (GDPR, CCPA). Even test emails
from real customer databases must never be committed.

**Must match:**
- `john.doe@company.com`
- `user+tag@sub.domain.co.uk`
- `"email": "customer@example.org"`

**Must NOT match (whitelist defaults):**
- `example@example.com`
- `test@test.com`
- `noreply@example.com`

---

### 2. `apiKey` *(TruffleHog-delegated)*

```
Regex     : (?:api[_\-]?key|api[_\-]?secret|access[_\-]?token|auth[_\-]?token)\s*[:=]\s*["'`]([A-Za-z0-9\-_]{20,})["'`]
Flags     : global, case-insensitive
Placeholder: ***REDACTED_API_KEY***
Scope     : all files
```

**Rationale**: Catches the most common pattern of assigning an API key to a variable.
Requires a key-like prefix to reduce false positives on random long strings.

**Must match:**
- `api_key = "abc123def456ghi789jkl012"`
- `"apiSecret": "very-long-secret-value-here-1234"`
- `access_token: 'eyJhbGciOiJIUzI1NiJ9abc'`

**Must NOT match:**
- `apiKeyPrefix = "PROD"` *(too short)*
- `// api_key documentation note` *(no assignment)*

---

### 3. `awsKey` *(TruffleHog-delegated)*

```
Regex     : \bAKIA[0-9A-Z]{16}\b
Flags     : global
Placeholder: ***REDACTED_AWS_KEY***
Scope     : all files
```

**Rationale**: AWS access key IDs follow a strict format (AKIA + 16 uppercase alphanumeric).
This pattern has near-zero false positives.

**Must match:**
- `AKIAIOSFODNN7EXAMPLE`
- `aws_access_key_id=AKIAI44QH8DHBEXAMPLE`

**Must NOT match:**
- `BKIAIOSFODNN7EXAMPLE` *(wrong prefix)*
- `AKIAshort` *(too short)*

---

### 4. `awsSecret` *(TruffleHog-delegated)*

```
Regex     : (?:aws[_\-]?secret|secret[_\-]?access[_\-]?key)\s*[:=]\s*["'`]?([A-Za-z0-9/+=]{40})["'`]?
Flags     : global, case-insensitive
Placeholder: ***REDACTED_AWS_SECRET***
Scope     : all files
```

**Rationale**: AWS secret access keys are exactly 40 base64 characters, often near an `AKIA` key.

---

### 5. `bearerToken` *(TruffleHog-delegated)*

```
Regex     : Bearer\s+[A-Za-z0-9\-._~+/]+=*
Flags     : global, case-insensitive
Placeholder: Bearer ***REDACTED_TOKEN***
Scope     : all files
```

**Rationale**: Bearer tokens in Authorization headers or hardcoded in source files are credentials.

**Must match:**
- `Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def`
- `headers.set('Authorization', 'Bearer token123abc')`

---

### 6. `privateKey` *(TruffleHog-delegated)*

```
Regex     : -----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----
Flags     : global, multiline/dotall
Placeholder: ***REDACTED_PRIVATE_KEY***
Scope     : all files
```

**Rationale**: Private keys committed to a repo must be considered fully compromised.
Rotate immediately if found.

---

### 7. `password` *(TruffleHog-delegated)*

```
Regex     : \b(?:password|passwd|pwd)\s*[:=]\s*["'`][^"'`\n]{4,}["'`]
Flags     : global, case-insensitive
Placeholder: <key_portion>= "***REDACTED***"
             (preserve the key name, replace only the value)
Scope     : all files
```

**Rationale**: Hardcoded passwords in config files and source code are among the most
common credential leaks in git history.

**Must match:**
- `password = "super-secret-123"`
- `"passwd": "hunter2"`
- `DB_PWD='p@ssw0rd!'`

**Must NOT match:**
- `// Check if password is valid` *(comment, no assignment)*
- `password = ""` *(empty, less than 4 chars)*
- `passwordField = someVariable` *(no quoted literal)*

---

### 8. `secret` (generic) *(TruffleHog-delegated)*

```
Regex     : \b(?:secret|private[_\-]?key|client[_\-]?secret)\s*[:=]\s*["'`][^"'`\n]{8,}["'`]
Flags     : global, case-insensitive
Placeholder: ***REDACTED_SECRET***
Scope     : all files
```

---

### 9. `creditCard`

```
Regex     : \b(?:
              4\d{3}[- ]?(?:\d{4}[- ]?){2}\d{4}           # Visa (16 digits)
             |5[1-5]\d{2}[- ]?(?:\d{4}[- ]?){2}\d{4}      # Mastercard (16 digits)
             |3[47]\d{2}[- ]?\d{6}[- ]?\d{5}              # Amex (15 digits, 4-6-5)
             |6(?:011|5\d{2})[- ]?(?:\d{4}[- ]?){2}\d{4}  # Discover (16 digits)
            )\b
Flags     : global
Placeholder: ***REDACTED_CC***
Scope     : all files
```

**Rationale**: Validates Visa/MC/Amex/Discover format with correct digit counts.
Luhn algorithm validation is **implemented** to reduce false positives.

---

### 10. `ipAddress` (disabled by default)

```
Regex     : \b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b
Flags     : global
Placeholder: ***REDACTED_IP***
Scope     : all files
```

**Rationale**: Disabled by default. Many IP addresses in code (127.0.0.1, 0.0.0.0, etc.)
are legitimate configuration values. Enable only when scanning data exports.

---

### 11. `customerName` (disabled by default)

```
Regex     : (?:"(?:name|full_?name|customer_?name)"|'(?:name|full_?name|customer_?name)')\s*:\s*["'`]([A-Z][a-z]+ [A-Z][a-z]+)["'`]
Flags     : global
Placeholder: <key>: "user_<hash4(match)>"
Scope     : .json, .yaml, .yml, .csv, .tsv, .xml
```

**Rationale**: Full names (First Last) in structured data files are PII. Disabled by default
because they have a high false-positive rate in code (e.g., author names in package.json).

---

## Custom Patterns

Users add custom patterns in `config.json` under `customPatterns`:

```json
{
  "customPatterns": [
    {
      "name": "internalUserId",
      "regex": "usr_[0-9]{8}",
      "placeholder": "usr_***REDACTED***",
      "description": "Internal user ID format",
      "enabled": true,
      "fileTypes": [".json", ".csv"]
    }
  ]
}
```

`fileTypes` is optional (empty = all included files).
`placeholder` may be a static string. Dynamic placeholders (using hash) are only
supported in built-in patterns.

---

## Pattern Evaluation Order

1. Built-in patterns are evaluated first, in the order listed in this document.
2. Custom patterns are evaluated after built-in patterns.
3. Whitelist check is applied to EVERY match before it is recorded as a detection.
4. If a string matches multiple patterns, all detections are recorded independently.
   The anonymizer processes them in reverse-index order (Section 9.3 of SKILL.md),
   so overlapping matches at the same position are handled safely.
