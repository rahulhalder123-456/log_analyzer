# Log Analyzer (Rust)

A lightweight intrusion detection-style log analyzer that parses logs, normalizes events, and evaluates detection rules.

Supported log families:
- Structured auth lines (`RFC3339 EventType user ip`)
- Linux auth/syslog (`sshd`, session, sudo)
- Apache/Nginx access logs (common/combined, optional X-Forwarded-For at end)
- Apache/Nginx error logs
- IIS W3C access logs (`#Fields:` aware)

## Quickstart

### 1. Build and run (text output)

```powershell
cargo run -- --file tmp-tests\bruteforce.log
```

### 2. Run with JSON output (NDJSON-style lines)

```powershell
cargo run -- --file tmp-tests\spray.log --output json
```

### 3. Use a custom rules config

```powershell
cargo run -- --file tmp-tests\spray.log --config rules.toml --output json
```

### 4. Try web detections

```powershell
cargo run -- --file tmp-tests\web_probe.log --config tmp-tests\rules-web-demo.toml --output json
cargo run -- --file tmp-tests\web_scanner.log --config tmp-tests\rules-web-demo.toml --output json
```

## Config (`rules.toml`)

```toml
window_seconds = 60
alert_suppression_seconds = 30
max_tracked_entities = 50000
trust_x_forwarded_for = false

[web]
suspicious_statuses = [401, 403, 404]
suspicious_path_keywords = ["wp-admin", "wp-login", "phpmyadmin", ".env", ".git", "admin", "shell", "config"]
scanner_signatures = ["sqlmap", "nikto", "nmap", "masscan", "acunetix", "wpscan", "nessus", "zgrab", "gobuster", "dirbuster", "whatweb"]

[rules.bruteforce_failed_login]
enabled = true
threshold = 3

[rules.bruteforce_invalid_user]
enabled = true
threshold = 3

[rules.ip_spray]
enabled = true
threshold = 3

[rules.web_path_probe]
enabled = true
threshold = 20

[rules.web_5xx_burst]
enabled = true
threshold = 15

[rules.web_scanner_user_agent]
enabled = true
threshold = 2
```

## Alert Types

- `failed_login` (`High`): repeated failed logins for the same `(username, source_ip)` within window.
- `invalid_user` (`High`): repeated invalid-user attempts for the same `(username, source_ip)` within window.
- `ip_spray` (`Critical`): one source IP targets many distinct usernames within window.
- `web_path_probe` (`High`): one source IP probes many distinct suspicious paths (401/403/404).
- `web_5xx_burst` (`High`): one source IP causes repeated 5xx responses.
- `web_scanner_user_agent` (`High`): scanner-like user-agent signatures repeatedly observed from one source IP.

## Production Controls

- `alert_suppression_seconds`: suppresses repeated identical alerts for a cooldown window.
- `max_tracked_entities`: bounds in-memory per-rule tracking maps.
- `trust_x_forwarded_for`: if `true`, parser prefers `X-Forwarded-For` client IP; keep `false` unless logs come from trusted reverse proxies.
- `web.suspicious_statuses`: status codes treated as suspicious for path probing.
- `web.suspicious_path_keywords`: path substrings used for probe/error-path detection.
- `web.scanner_signatures`: scanner fingerprints matched against user-agent values.

## Output

- Text mode: human-readable alerts + summary + parser-error breakdown.
- JSON mode: one JSON line per alert, then summary and parse-error breakdown.

## Testing

```powershell
cargo test --tests
cargo test
```
