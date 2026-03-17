# sensitive-guard — Runtime Adapter Specifications

Each adapter implements the same interface described in SKILL.md Section 9.
This file provides the concrete implementation spec for each supported runtime.

> [!NOTE]
> **Currently implemented:** Python (`runner.py`) only.
> The remaining adapter specs (Node.js, Ruby, Go, Java, PHP, Shell) are design
> references for future implementation — no runner files exist for them yet.

---

## Interface Contract (All Runtimes)

Every runner must:
1. Read `<repo_root>/.sensitive-guard/config.json`.
2. Obtain staged files via: `git diff --cached --name-only --diff-filter=ACMR`
3. Filter files using the include/exclude glob patterns in config.
4. Skip files larger than `config.maxFileSizeKb * 1024` bytes.
5. For each file: scan → anonymize → write → git add (if detections > 0).
6. Write audit log entries if `config.audit.enabled`.
7. Print report to stdout.
8. Exit with code `1` if `config.mode == "block"` AND total detections > 0.
9. Exit with code `0` in all other cases.

The runner receives the subcommand as a command-line argument (e.g. `scan`, `status`,
`--self-test`, `--dry-run`). When invoked with no arguments (as a pre-commit hook), it
defaults to hook mode. Configuration is always read from `config.json`.
The repo root is resolved via `git rev-parse --show-toplevel`.

---

## Node.js Adapter (`runner.mjs`)

**Minimum version**: Node.js 18 (ESM native, `fs/promises`, no external dependencies)

**File type detection**: Use `path.extname(filePath)`.

**Glob filtering**: Use the `minimatch` package if available in `node_modules`.
If not, implement a simple glob matcher supporting `**`, `*`, `?`, `{a,b}`.

**JSON handling**:
```js
const obj = JSON.parse(content)
const indent = detectIndent(content) // count leading spaces of second line
// recurse into all string values, scan each, replace in obj
const result = JSON.stringify(obj, null, indent)
```

**YAML handling**: Use `js-yaml` if available in `node_modules` (common transitive dep).
```js
import yaml from 'js-yaml'
const obj = yaml.load(content)
// recurse into all string values
const result = yaml.dump(obj, { lineWidth: -1 })
```

**Regex reset**: Always create `new RegExp(pattern.source, pattern.flags)` per file scan.
Never reuse a stateful `/g` regex object across calls.

**Git commands**: Use `child_process.execSync` with `{ encoding: 'utf8' }`.

**No external dependencies required**. If a helper library (`js-yaml`, `minimatch`) is not
present, implement a fallback (plain text scan for YAML, simple glob for patterns).

---

## Python Adapter (`runner.py`)

**Minimum version**: Python 3.8 (stdlib only — no external packages)

**Imports**: `re`, `json`, `os`, `sys`, `subprocess`, `pathlib`, `datetime`, `fnmatch`

**Glob filtering**: Use `fnmatch.fnmatch` with pattern expansion for `{a,b}` alternatives.
The `**` pattern requires manual recursive expansion using `pathlib.Path.rglob`.

**JSON handling**:
```python
import json
obj = json.loads(content)
indent = detect_indent(content)  # count spaces before first value key
# walk all string values in obj recursively
result = json.dumps(obj, indent=indent, ensure_ascii=False)
```

**YAML handling**: Use `import yaml` if PyYAML is installed.
If not installed, scan the file as plain text (fallback).

**Regex**: Use `re.finditer(pattern, content, re.IGNORECASE)` for global matching.
The `re` module does not have stateful global regexes — create a new pattern per scan call.

**Multiline patterns** (privateKey): Use `re.DOTALL` flag.

**Hash function**:
```python
def hash4(value: str) -> str:
    h = 0
    for c in value:
        h = (h * 31 + ord(c)) & 0xFFFFFFFF
    return int_to_base36(h)[:4]
```

**Git commands**: Use `subprocess.run(['git', ...], capture_output=True, text=True)`.

---

## Ruby Adapter (`runner.rb`)

**Minimum version**: Ruby 2.7 (stdlib only)

**Requires**: `json`, `open3`, `fileutils`, `date`, `pathname`

**Glob filtering**: Use `File.fnmatch(pattern, path, File::FNM_PATHNAME | File::FNM_EXTGLOB)`.

**JSON handling**:
```ruby
require 'json'
obj = JSON.parse(content)
# recurse into all String values
result = JSON.pretty_generate(obj)
```

**YAML handling**: Use `require 'yaml'` (stdlib).
```ruby
obj = YAML.safe_load(content)
result = obj.to_yaml
```

**Regex**: Ruby's String#scan and String#gsub use `Regexp` objects.
Always instantiate a fresh `Regexp.new(source, flags)` per scan call.
The `/g` flag equivalent in Ruby is the use of `String#scan` or `String#gsub` without
anchors — it already finds all occurrences.

**Important**: Ruby's `Regexp` is NOT stateful between calls. A compiled `Regexp`
can safely be reused across files (unlike JavaScript).

**Git commands**: Use `Open3.capture2('git', ...)`.

---

## Go Adapter (`runner.go`)

**Minimum version**: Go 1.18 (stdlib only)

**Single file**: `runner.go` is a standalone program invoked with `go run`.
For production use, compile to a binary with `go build -o .sensitive-guard/runner`.

**Imports**: `encoding/json`, `os`, `os/exec`, `path/filepath`, `regexp`, `strings`,
`bufio`, `fmt`, `time`, `strconv`

**Glob filtering**: Use `filepath.Match` for simple patterns.
For `**` support, walk the directory tree manually.

**JSON handling**:
```go
var obj interface{}
json.Unmarshal([]byte(content), &obj)
// walk interface{} tree, scan all string values
out, _ := json.MarshalIndent(obj, "", originalIndent)
```

**YAML handling**: Go stdlib has no YAML parser. Scan as plain text.
Optionally, if `gopkg.in/yaml.v3` is in `go.mod`, use it.

**Regex**: Go uses `regexp.MustCompile`. All regex in Go are non-stateful (no `/g` flag needed).
`regexp.FindAllStringIndex(content, -1)` returns all matches.

**Hash function**:
```go
func hash4(s string) string {
    var h uint32
    for _, c := range s {
        h = h*31 + uint32(c)
    }
    return strconv.FormatUint(uint64(h), 36)[:4]
}
```

**Note on compilation**: When using `go run`, compilation happens at hook time (~1-2s overhead).
For performance-sensitive projects, add a `make build-hooks` target that compiles the runner once.

---

## Java Adapter (`runner.java`)

**Minimum version**: Java 11 (source launcher: `java runner.java`)
For Java 8 compatibility, compile with `javac` first.

**No external dependencies.** Use:
- `java.nio.file.*` for file I/O
- `java.util.regex.*` for pattern matching
- `org.json` is NOT available by default — parse JSON manually or use `javax.json` (Java EE)

**JSON handling**: Since Java stdlib has no JSON parser, implement a minimal recursive
descent parser for the subset needed (string value extraction), OR scan JSON as plain text.
Plain text scanning for JSON is acceptable — false positives in JSON keys are unlikely
given the specificity of the patterns.

**Regex**: Java `Pattern` + `Matcher` are non-stateful when used correctly:
```java
Pattern p = Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
Matcher m = p.matcher(content);
while (m.find()) {
    // m.start(), m.end(), m.group()
}
```

**Multiline** (privateKey): Add `Pattern.DOTALL` flag.

**Git commands**: Use `ProcessBuilder`.

---

## PHP Adapter (`runner.php`)

**Minimum version**: PHP 7.4 (stdlib only)

**Glob filtering**: Use `fnmatch($pattern, $file)`.
For `**` patterns, use `RecursiveDirectoryIterator`.

**JSON handling**:
```php
$obj = json_decode($content, true);
// recurse into all string values
$result = json_encode($obj, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
```

**YAML handling**: PHP has no native YAML parser in stdlib. Scan as plain text.

**Regex**: Use `preg_match_all($pattern, $content, $matches, PREG_OFFSET_CAPTURE)`.
Returns all matches with byte offsets. PHP regex is non-stateful.

**Git commands**: Use `exec('git ...')` or `shell_exec`.

---

## Shell Adapter (`runner.sh`)

**Used when**: No runtime is detected, or as universal fallback.
**Requires**: POSIX sh, `git`, `grep`, `sed`, `awk` (available on all Unix systems)

**Limitations**:
- Shell cannot parse JSON or YAML structurally — all files are scanned as plain text.
- No hash4 placeholder (use static `***REDACTED***` for all patterns).
- No audit log (file append is possible but JSON formatting is complex in pure shell).
- `grep -oP` (Perl regex) required for some patterns — fallback to basic regex if unavailable.

**Glob filtering**: Use shell `case` pattern matching.

**Core scan loop**:
```sh
staged_files=$(git diff --cached --name-only --diff-filter=ACMR)
for file in $staged_files; do
    # Check include/exclude (simplified: file extension matching)
    scan_file "$file"
done
```

**Anonymization**: Use `sed -i` (GNU) or `sed -i ''` (BSD/macOS) for in-place replacement.
Pattern example:
```sh
sed -E "s/[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}/***REDACTED_EMAIL***/g" "$file"
```

**Note**: The shell adapter is the least capable. Recommend upgrading to any other runtime
when possible. It should be clearly communicated to the user that shell mode provides
basic protection only.

---

## File-Type Handling Matrix

| File extension | JSON parse | YAML parse | ENV parse | Plain text |
|----------------|:----------:|:----------:|:---------:|:----------:|
| `.json`        | ✅ primary  | -          | -         | fallback   |
| `.yaml`, `.yml`| -          | ✅ primary  | -         | fallback   |
| `.env`, `.env.*`| -         | -          | ✅ primary | -          |
| `.toml`        | -          | -          | -         | ✅          |
| `.ini`, `.cfg` | -          | -          | -         | ✅          |
| `.properties`  | -          | -          | ✅ (k=v)   | -          |
| `.xml`         | -          | -          | -         | ✅          |
| All code files | -          | -          | -         | ✅          |

**ENV parse rule**: Split by newline. For each line:
- Skip if starts with `#` (comment).
- Skip if no `=` present.
- Scan only the portion AFTER the first `=`.
- Leave the KEY untouched.

---

## Performance Targets

| Files per commit | Expected runtime | Threshold |
|-----------------|-----------------|-----------|
| ≤ 10 files      | < 100ms         | All runtimes |
| ≤ 50 files      | < 500ms         | All runtimes |
| > 50 files      | < 2000ms        | Acceptable |

For Go and Java (compiled): hook startup overhead is ~0ms (binary) or ~1-2s (interpreted).
For Node.js, Python, Ruby, PHP: startup overhead is ~50-200ms.
