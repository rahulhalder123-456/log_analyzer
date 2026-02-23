use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_path(prefix: &str, ext: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time before unix epoch")
        .as_nanos();
    std::env::temp_dir().join(format!("{prefix}_{nanos}.{ext}"))
}

fn write_temp_config(
    failed_login_threshold: usize,
    invalid_user_threshold: usize,
    ip_spray_threshold: usize,
    ip_spray_enabled: bool,
) -> PathBuf {
    let path = unique_path("log_analyzer_rules", "toml");
    let content = format!(
        r#"window_seconds = 60
alert_suppression_seconds = 0
max_tracked_entities = 50000
trust_x_forwarded_for = false

[rules.bruteforce_failed_login]
enabled = true
threshold = {failed_login_threshold}

[rules.bruteforce_invalid_user]
enabled = true
threshold = {invalid_user_threshold}

[rules.ip_spray]
enabled = {ip_spray_enabled}
threshold = {ip_spray_threshold}

[rules.web_path_probe]
enabled = false
threshold = 1000

[rules.web_5xx_burst]
enabled = false
threshold = 1000

[rules.web_scanner_user_agent]
enabled = false
threshold = 1000
"#
    );
    fs::write(&path, content).expect("failed to write temp config");
    path
}

fn write_temp_web_config(
    path_probe_enabled: bool,
    path_probe_threshold: usize,
    web_5xx_enabled: bool,
    web_5xx_threshold: usize,
    scanner_enabled: bool,
    scanner_threshold: usize,
) -> PathBuf {
    let path = unique_path("log_analyzer_web_rules", "toml");
    let content = format!(
        r#"window_seconds = 60
alert_suppression_seconds = 0
max_tracked_entities = 50000
trust_x_forwarded_for = false

[rules.bruteforce_failed_login]
enabled = false
threshold = 1000

[rules.bruteforce_invalid_user]
enabled = false
threshold = 1000

[rules.ip_spray]
enabled = false
threshold = 1000

[rules.web_path_probe]
enabled = {path_probe_enabled}
threshold = {path_probe_threshold}

[rules.web_5xx_burst]
enabled = {web_5xx_enabled}
threshold = {web_5xx_threshold}

[rules.web_scanner_user_agent]
enabled = {scanner_enabled}
threshold = {scanner_threshold}
"#
    );
    fs::write(&path, content).expect("failed to write temp web config");
    path
}

fn write_temp_web_behavior_config(
    trust_x_forwarded_for: bool,
    alert_suppression_seconds: u64,
    path_probe_threshold: usize,
) -> PathBuf {
    let path = unique_path("log_analyzer_web_behavior", "toml");
    let content = format!(
        r#"window_seconds = 60
alert_suppression_seconds = {alert_suppression_seconds}
max_tracked_entities = 50000
trust_x_forwarded_for = {trust_x_forwarded_for}

[rules.bruteforce_failed_login]
enabled = false
threshold = 1000

[rules.bruteforce_invalid_user]
enabled = false
threshold = 1000

[rules.ip_spray]
enabled = false
threshold = 1000

[rules.web_path_probe]
enabled = true
threshold = {path_probe_threshold}

[rules.web_5xx_burst]
enabled = false
threshold = 1000

[rules.web_scanner_user_agent]
enabled = false
threshold = 1000
"#
    );
    fs::write(&path, content).expect("failed to write temp web behavior config");
    path
}

fn write_temp_log(content: &str) -> PathBuf {
    let path = unique_path("log_analyzer_log", "log");
    fs::write(&path, content).expect("failed to write temp log");
    path
}

#[test]
fn json_mode_emits_alert_and_summary() {
    let cfg = write_temp_config(3, 3, 3, true);

    let mut cmd = cargo_bin_cmd!();
    cmd.args([
        "--file",
        "tmp-tests/spray.log",
        "--config",
        cfg.to_str().expect("invalid cfg path"),
        "--output",
        "json",
    ]);

    cmd.assert()
        .success()
        .stdout(predicate::str::contains(r#""kind":"alert""#))
        .stdout(predicate::str::contains(r#""rule_id":"ip_spray""#))
        .stdout(predicate::str::contains(r#""kind":"summary""#))
        .stdout(predicate::str::contains(r#""alerts":1"#));
}

#[test]
fn text_mode_emits_human_alert() {
    let cfg = write_temp_config(3, 3, 3, true);

    let mut cmd = cargo_bin_cmd!();
    cmd.args([
        "--file",
        "tmp-tests/bruteforce.log",
        "--config",
        cfg.to_str().expect("invalid cfg path"),
        "--output",
        "text",
    ]);

    cmd.assert()
        .success()
        .stdout(predicate::str::contains("[High]"))
        .stdout(predicate::str::contains("rule_id=failed_login"));
}

#[test]
fn disabling_ip_spray_rule_prevents_spray_alert() {
    let cfg = write_temp_config(3, 3, 3, false);

    let mut cmd = cargo_bin_cmd!();
    cmd.args([
        "--file",
        "tmp-tests/spray.log",
        "--config",
        cfg.to_str().expect("invalid cfg path"),
        "--output",
        "json",
    ]);

    cmd.assert()
        .success()
        .stdout(predicate::str::contains(r#""alerts":0"#))
        .stdout(predicate::str::contains(r#""rule_id":"ip_spray""#).not());
}

#[test]
fn malformed_log_increments_parser_errors() {
    let cfg = write_temp_config(10, 10, 10, true);
    let malformed_log = write_temp_log(
        "this is invalid\n2026-02-22T10:00:00Z UnknownEvent user1 192.168.1.10\n2026-02-22T10:00:05Z FailedLogin user1 192.168.1.10\n",
    );

    let mut cmd = cargo_bin_cmd!();
    cmd.args([
        "--file",
        malformed_log.to_str().expect("invalid log path"),
        "--config",
        cfg.to_str().expect("invalid cfg path"),
        "--output",
        "json",
    ]);

    cmd.assert()
        .success()
        .stdout(predicate::str::contains(r#""total_lines":3"#))
        .stdout(predicate::str::contains(r#""parsed_lines":1"#))
        .stdout(predicate::str::contains(r#""parser_errors":2"#));
}

#[test]
fn invalid_output_mode_fails() {
    let mut cmd = cargo_bin_cmd!();
    cmd.args(["--file", "tmp-tests/bruteforce.log", "--output", "xml"]);

    cmd.assert()
        .failure()
        .stderr(predicate::str::contains("Invalid --output value"));
}

#[test]
fn iis_headers_are_ignored_and_rows_are_parsed() {
    let cfg = write_temp_config(10, 10, 10, true);
    let iis_log = write_temp_log(
        "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip sc-status cs-username cs(User-Agent)\n2026-02-22 10:00:01 GET /index.html - 192.168.1.10 200 - Mozilla/5.0\n2026-02-22 10:00:02 GET /missing - 192.168.1.10 404 - Mozilla/5.0\n",
    );

    let mut cmd = cargo_bin_cmd!();
    cmd.args([
        "--file",
        iis_log.to_str().expect("invalid log path"),
        "--config",
        cfg.to_str().expect("invalid cfg path"),
        "--output",
        "json",
    ]);

    cmd.assert()
        .success()
        .stdout(predicate::str::contains(r#""total_lines":4"#))
        .stdout(predicate::str::contains(r#""parsed_lines":2"#))
        .stdout(predicate::str::contains(r#""parser_errors":0"#));
}

#[test]
fn web_path_probe_rule_alerts() {
    let cfg = write_temp_web_config(true, 3, false, 1000, false, 1000);
    let log = write_temp_log(
        r#"203.0.113.10 - - [22/Feb/2026:10:00:01 +0000] "GET /admin HTTP/1.1" 404 12 "-" "Mozilla/5.0"
203.0.113.10 - - [22/Feb/2026:10:00:02 +0000] "GET /phpmyadmin HTTP/1.1" 404 12 "-" "Mozilla/5.0"
203.0.113.10 - - [22/Feb/2026:10:00:03 +0000] "GET /.env HTTP/1.1" 403 12 "-" "Mozilla/5.0"
"#,
    );

    let mut cmd = cargo_bin_cmd!();
    cmd.args([
        "--file",
        log.to_str().expect("invalid log path"),
        "--config",
        cfg.to_str().expect("invalid cfg path"),
        "--output",
        "json",
    ]);

    cmd.assert()
        .success()
        .stdout(predicate::str::contains(r#""rule_id":"web_path_probe""#))
        .stdout(predicate::str::contains(r#""alerts":1"#));
}

#[test]
fn web_5xx_burst_rule_alerts() {
    let cfg = write_temp_web_config(false, 1000, true, 2, false, 1000);
    let log = write_temp_log(
        r#"203.0.113.11 - - [22/Feb/2026:10:00:01 +0000] "GET /api HTTP/1.1" 500 12 "-" "Mozilla/5.0"
203.0.113.11 - - [22/Feb/2026:10:00:02 +0000] "GET /api HTTP/1.1" 503 12 "-" "Mozilla/5.0"
"#,
    );

    let mut cmd = cargo_bin_cmd!();
    cmd.args([
        "--file",
        log.to_str().expect("invalid log path"),
        "--config",
        cfg.to_str().expect("invalid cfg path"),
        "--output",
        "json",
    ]);

    cmd.assert()
        .success()
        .stdout(predicate::str::contains(r#""rule_id":"web_5xx_burst""#))
        .stdout(predicate::str::contains(r#""alerts":1"#));
}

#[test]
fn web_scanner_user_agent_rule_alerts() {
    let cfg = write_temp_web_config(false, 1000, false, 1000, true, 2);
    let log = write_temp_log(
        r#"203.0.113.12 - - [22/Feb/2026:10:00:01 +0000] "GET / HTTP/1.1" 404 12 "-" "sqlmap/1.8.2#stable (http://sqlmap.org)"
203.0.113.12 - - [22/Feb/2026:10:00:02 +0000] "GET /admin HTTP/1.1" 404 12 "-" "sqlmap/1.8.2#stable (http://sqlmap.org)"
"#,
    );

    let mut cmd = cargo_bin_cmd!();
    cmd.args([
        "--file",
        log.to_str().expect("invalid log path"),
        "--config",
        cfg.to_str().expect("invalid cfg path"),
        "--output",
        "json",
    ]);

    cmd.assert()
        .success()
        .stdout(predicate::str::contains(
            r#""rule_id":"web_scanner_user_agent""#,
        ))
        .stdout(predicate::str::contains(r#""alerts":1"#));
}

#[test]
fn apache_and_nginx_error_lines_are_parsed() {
    let cfg = write_temp_web_config(false, 1000, false, 1000, false, 1000);
    let log = write_temp_log(
        r#"[Sun Feb 22 10:00:01.123456 2026] [authz_core:error] [pid 1234:tid 5678] [client 198.51.100.25:50312] AH01630: client denied by server configuration: /var/www/html/private
2026/02/22 10:00:02 [error] 1234#0: *1 open() "/var/www/html/wp-login.php" failed (2: No such file or directory), client: 198.51.100.24, server: example.com, request: "GET /wp-login.php HTTP/1.1", host: "example.com"
"#,
    );

    let mut cmd = cargo_bin_cmd!();
    cmd.args([
        "--file",
        log.to_str().expect("invalid log path"),
        "--config",
        cfg.to_str().expect("invalid cfg path"),
        "--output",
        "json",
    ]);

    cmd.assert()
        .success()
        .stdout(predicate::str::contains(r#""total_lines":2"#))
        .stdout(predicate::str::contains(r#""parsed_lines":2"#))
        .stdout(predicate::str::contains(r#""parser_errors":0"#));
}

#[test]
fn trust_xff_merges_client_identity_for_probe_rule() {
    let cfg = write_temp_web_behavior_config(true, 0, 2);
    let log = write_temp_log(
        r#"10.0.0.10 - - [22/Feb/2026:10:00:01 +0000] "GET /admin HTTP/1.1" 404 12 "-" "Mozilla/5.0" "198.51.100.200"
10.0.0.11 - - [22/Feb/2026:10:00:02 +0000] "GET /phpmyadmin HTTP/1.1" 404 12 "-" "Mozilla/5.0" "198.51.100.200"
"#,
    );

    let mut cmd = cargo_bin_cmd!();
    cmd.args([
        "--file",
        log.to_str().expect("invalid log path"),
        "--config",
        cfg.to_str().expect("invalid cfg path"),
        "--output",
        "json",
    ]);

    cmd.assert()
        .success()
        .stdout(predicate::str::contains(r#""rule_id":"web_path_probe""#))
        .stdout(predicate::str::contains(r#""alerts":1"#));
}

#[test]
fn suppression_reduces_duplicate_web_alerts() {
    let cfg = write_temp_web_behavior_config(false, 60, 2);
    let log = write_temp_log(
        r#"203.0.113.50 - - [22/Feb/2026:10:00:01 +0000] "GET /admin HTTP/1.1" 404 12 "-" "Mozilla/5.0"
203.0.113.50 - - [22/Feb/2026:10:00:02 +0000] "GET /phpmyadmin HTTP/1.1" 404 12 "-" "Mozilla/5.0"
203.0.113.50 - - [22/Feb/2026:10:00:03 +0000] "GET /.env HTTP/1.1" 403 12 "-" "Mozilla/5.0"
"#,
    );

    let mut cmd = cargo_bin_cmd!();
    cmd.args([
        "--file",
        log.to_str().expect("invalid log path"),
        "--config",
        cfg.to_str().expect("invalid cfg path"),
        "--output",
        "json",
    ]);

    cmd.assert()
        .success()
        .stdout(predicate::str::contains(r#""rule_id":"web_path_probe""#))
        .stdout(predicate::str::contains(r#""alerts":1"#));
}
