mod web;

use self::web::{
    parse_apache_error_line, parse_apache_nginx_line, parse_iis_w3c_line_with_state,
    parse_nginx_error_line,
};
use crate::models::log_entry::{EventType, LogEntry};
use crate::schema::{EventOutcome, EventType as NormalizedEventType, NormalizedEvent};
use chrono::{DateTime, Datelike, NaiveDateTime, Utc};
use once_cell::sync::Lazy;
use regex::{Regex, RegexSet};
use std::net::IpAddr;

static SYSLOG_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+(?P<msg>.+)$",
    )
    .expect("invalid SYSLOG_RE")
});

static AUTH_EVENT_SET: Lazy<RegexSet> = Lazy::new(|| {
    RegexSet::new([
        r"^sshd\[\d+\]: Failed password",
        r"^sshd\[\d+\]: Accepted password",
        r"^sshd\[\d+\]: Invalid user",
        r"session opened for user",
        r"session closed for user",
        r"^sudo:.*COMMAND=",
    ])
    .expect("invalid AUTH_EVENT_SET")
});

static FAILED_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"^sshd\[\d+\]: Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)\b",
    )
    .expect("invalid FAILED_RE")
});

static ACCEPTED_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^sshd\[\d+\]: Accepted password for (?P<user>\S+) from (?P<ip>\S+)\b")
        .expect("invalid ACCEPTED_RE")
});

static INVALID_USER_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^sshd\[\d+\]: Invalid user (?P<user>\S+) from (?P<ip>\S+)\b")
        .expect("invalid INVALID_USER_RE")
});

static SESSION_OPEN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"session opened for user (?P<user>\S+)").expect("invalid SESSION_OPEN_RE")
});

static SESSION_CLOSE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"session closed for user (?P<user>\S+)").expect("invalid SESSION_CLOSE_RE")
});

static SUDO_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^sudo:\s*(?:(?P<user>\S+)\s*:)?\s*.*COMMAND=").expect("invalid SUDO_RE")
});

#[derive(Debug, Clone, PartialEq)]
pub enum ParseError {
    UnknownEvent,
    MissingField,
    InvalidTimestamp,
    InvalidIp,
}

#[derive(Default, Debug, Clone)]
pub struct ParserState {
    pub iis_fields: Option<Vec<String>>,
    pub trust_x_forwarded_for: bool,
}

impl ParserState {
    pub fn new(trust_x_forwarded_for: bool) -> Self {
        Self {
            iis_fields: None,
            trust_x_forwarded_for,
        }
    }
}

pub fn parse_log_line_with_state(
    state: &mut ParserState,
    line: &str,
) -> Result<Option<NormalizedEvent>, ParseError> {
    match parse_structured_log_line(line) {
        Ok(entry) => Ok(Some(to_normalized(entry))),
        Err(ParseError::InvalidIp) => Err(ParseError::InvalidIp),
        Err(_) => match parse_auth_log_line(line) {
            Ok(entry) => Ok(Some(to_normalized(entry))),
            Err(ParseError::InvalidIp) => Err(ParseError::InvalidIp),
            Err(_) => match parse_apache_nginx_line(line, state.trust_x_forwarded_for) {
                Ok(entry) => Ok(Some(entry)),
                Err(ParseError::InvalidIp) => Err(ParseError::InvalidIp),
                Err(_) => match parse_apache_error_line(line) {
                    Ok(entry) => Ok(Some(entry)),
                    Err(ParseError::InvalidIp) => Err(ParseError::InvalidIp),
                    Err(_) => match parse_nginx_error_line(line) {
                        Ok(entry) => Ok(Some(entry)),
                        Err(ParseError::InvalidIp) => Err(ParseError::InvalidIp),
                        Err(_) => parse_iis_w3c_line_with_state(state, line),
                    },
                },
            },
        },
    }
}

fn parse_structured_log_line(line: &str) -> Result<LogEntry, ParseError> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 4 {
        return Err(ParseError::MissingField);
    }

    let timestamp = DateTime::parse_from_rfc3339(parts[0])
        .map_err(|_| ParseError::InvalidTimestamp)?
        .with_timezone(&Utc);

    let event_type = match parts[1] {
        "FailedLogin" => EventType::FailedLogin,
        "SuccessfulLogin" => EventType::SuccessfulLogin,
        "InvalidUser" => EventType::InvalidUser,
        "Login" => EventType::Login,
        "Logout" => EventType::Logout,
        "SudoUsage" => EventType::SudoUsage,
        _ => return Err(ParseError::UnknownEvent),
    };

    let username = match parts[2] {
        "-" => None,
        value => Some(value.to_string()),
    };

    let ip_address = match parts[3] {
        "-" => None,
        value => Some(parse_ip(value)?),
    };

    Ok(LogEntry {
        timestamp,
        username,
        ip_address,
        event_type,
    })
}

fn parse_syslog_timestamp(month: &str, day: &str, time: &str) -> Result<DateTime<Utc>, ParseError> {
    let day_num: u32 = day.parse().map_err(|_| ParseError::InvalidTimestamp)?;
    let current_year = Utc::now().year();
    let full_timestamp = format!("{current_year} {month} {day_num:02} {time}");
    let naive = NaiveDateTime::parse_from_str(&full_timestamp, "%Y %b %d %H:%M:%S")
        .map_err(|_| ParseError::InvalidTimestamp)?;
    Ok(DateTime::from_naive_utc_and_offset(naive, Utc))
}

pub(super) fn parse_ip(value: &str) -> Result<String, ParseError> {
    value
        .parse::<IpAddr>()
        .map(|ip| ip.to_string())
        .map_err(|_| ParseError::InvalidIp)
}

fn parse_auth_log_line(line: &str) -> Result<LogEntry, ParseError> {
    let caps = SYSLOG_RE.captures(line).ok_or(ParseError::MissingField)?;

    let month = caps
        .name("month")
        .map(|m| m.as_str())
        .ok_or(ParseError::MissingField)?;
    let day = caps
        .name("day")
        .map(|m| m.as_str())
        .ok_or(ParseError::MissingField)?;
    let time = caps
        .name("time")
        .map(|m| m.as_str())
        .ok_or(ParseError::MissingField)?;
    let msg = caps
        .name("msg")
        .map(|m| m.as_str())
        .ok_or(ParseError::MissingField)?;

    let timestamp = parse_syslog_timestamp(month, day, time)?;
    let matches = AUTH_EVENT_SET.matches(msg);
    let event_idx = matches.iter().next().ok_or(ParseError::UnknownEvent)?;

    match event_idx {
        0 => {
            let event_caps = FAILED_RE.captures(msg).ok_or(ParseError::MissingField)?;
            let user = event_caps
                .name("user")
                .map(|m| m.as_str().to_string())
                .ok_or(ParseError::MissingField)?;
            let ip_str = event_caps
                .name("ip")
                .map(|m| m.as_str())
                .ok_or(ParseError::MissingField)?;
            let ip_address = Some(parse_ip(ip_str)?);
            Ok(LogEntry {
                timestamp,
                username: Some(user),
                ip_address,
                event_type: EventType::FailedLogin,
            })
        }
        1 => {
            let event_caps = ACCEPTED_RE.captures(msg).ok_or(ParseError::MissingField)?;
            let user = event_caps
                .name("user")
                .map(|m| m.as_str().to_string())
                .ok_or(ParseError::MissingField)?;
            let ip_str = event_caps
                .name("ip")
                .map(|m| m.as_str())
                .ok_or(ParseError::MissingField)?;
            let ip_address = Some(parse_ip(ip_str)?);
            Ok(LogEntry {
                timestamp,
                username: Some(user),
                ip_address,
                event_type: EventType::SuccessfulLogin,
            })
        }
        2 => {
            let event_caps = INVALID_USER_RE
                .captures(msg)
                .ok_or(ParseError::MissingField)?;
            let user = event_caps
                .name("user")
                .map(|m| m.as_str().to_string())
                .ok_or(ParseError::MissingField)?;
            let ip_str = event_caps
                .name("ip")
                .map(|m| m.as_str())
                .ok_or(ParseError::MissingField)?;
            let ip_address = Some(parse_ip(ip_str)?);
            Ok(LogEntry {
                timestamp,
                username: Some(user),
                ip_address,
                event_type: EventType::InvalidUser,
            })
        }
        3 => {
            let username = SESSION_OPEN_RE
                .captures(msg)
                .and_then(|c| c.name("user").map(|m| m.as_str().to_string()));
            Ok(LogEntry {
                timestamp,
                username,
                ip_address: None,
                event_type: EventType::Login,
            })
        }
        4 => {
            let username = SESSION_CLOSE_RE
                .captures(msg)
                .and_then(|c| c.name("user").map(|m| m.as_str().to_string()));
            Ok(LogEntry {
                timestamp,
                username,
                ip_address: None,
                event_type: EventType::Logout,
            })
        }
        5 => {
            let username = SUDO_RE
                .captures(msg)
                .and_then(|c| c.name("user").map(|m| m.as_str().to_string()));
            Ok(LogEntry {
                timestamp,
                username,
                ip_address: None,
                event_type: EventType::SudoUsage,
            })
        }
        _ => Err(ParseError::UnknownEvent),
    }
}

pub fn to_normalized(entry: LogEntry) -> NormalizedEvent {
    let (event_type, outcome, raw_kind) = match entry.event_type {
        EventType::FailedLogin => (
            NormalizedEventType::Authentication,
            EventOutcome::Failure,
            "FailedLogin",
        ),
        EventType::SuccessfulLogin => (
            NormalizedEventType::Authentication,
            EventOutcome::Success,
            "SuccessfulLogin",
        ),
        EventType::InvalidUser => (
            NormalizedEventType::Authentication,
            EventOutcome::Failure,
            "InvalidUser",
        ),
        EventType::Login => (NormalizedEventType::Session, EventOutcome::Success, "Login"),
        EventType::Logout => (
            NormalizedEventType::Session,
            EventOutcome::Unknown,
            "Logout",
        ),
        EventType::SudoUsage => (
            NormalizedEventType::Privilege,
            EventOutcome::Unknown,
            "SudoUsage",
        ),
    };

    NormalizedEvent {
        timestamp: entry.timestamp,
        username: entry.username,
        source_ip: entry.ip_address,
        event_type,
        outcome,
        raw_kind: raw_kind.to_string(),
        method: None,
        path: None,
        status: None,
        bytes: None,
        refererer: None,
        user_agent: None,
        host: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{EventOutcome, EventType as NormalizedEventType};

    fn parse_single_line(line: &str) -> Result<NormalizedEvent, ParseError> {
        let mut state = ParserState::default();
        match parse_log_line_with_state(&mut state, line)? {
            Some(event) => Ok(event),
            None => Err(ParseError::UnknownEvent),
        }
    }

    #[test]
    fn parses_structured_failed_login() {
        let line = "2026-02-22T10:00:00Z FailedLogin user1 192.168.1.10";
        let e = parse_single_line(line).expect("should parse");
        assert_eq!(e.raw_kind, "FailedLogin");
        assert_eq!(e.event_type, NormalizedEventType::Authentication);
        assert_eq!(e.outcome, EventOutcome::Failure);
        assert_eq!(e.username.as_deref(), Some("user1"));
        assert_eq!(e.source_ip.as_deref(), Some("192.168.1.10"));
    }

    #[test]
    fn parses_auth_failed_password_line() {
        let line = "Jan 10 10:00:01 host sshd[100]: Failed password for admin from 192.168.1.50 port 22 ssh2";
        let e = parse_single_line(line).expect("should parse");
        assert_eq!(e.raw_kind, "FailedLogin");
        assert_eq!(e.username.as_deref(), Some("admin"));
        assert_eq!(e.source_ip.as_deref(), Some("192.168.1.50"));
    }

    #[test]
    fn parses_auth_single_digit_day() {
        let line = "Jan  7 09:00:01 host sshd[100]: Failed password for admin from 192.168.1.50 port 22 ssh2";
        let e = parse_single_line(line).expect("should parse");
        assert_eq!(e.raw_kind, "FailedLogin");
        assert_eq!(e.username.as_deref(), Some("admin"));
    }

    #[test]
    fn parses_apache_combined_line() {
        let line = r#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://example.com/start.html" "Mozilla/4.08 [en]""#;
        let e = parse_single_line(line).expect("should parse apache line");
        assert_eq!(e.raw_kind, "WebAccess");
        assert_eq!(e.event_type, NormalizedEventType::Session);
        assert_eq!(e.outcome, EventOutcome::Success);
        assert_eq!(e.username.as_deref(), Some("frank"));
        assert_eq!(e.source_ip.as_deref(), Some("127.0.0.1"));
    }

    #[test]
    fn parses_nginx_common_line() {
        let line = r#"192.168.1.10 - - [22/Feb/2026:10:00:01 +0000] "GET /does-not-exist HTTP/1.1" 404 153"#;
        let e = parse_single_line(line).expect("should parse nginx line");
        assert_eq!(e.raw_kind, "WebAccess");
        assert_eq!(e.event_type, NormalizedEventType::Session);
        assert_eq!(e.outcome, EventOutcome::Failure);
        assert_eq!(e.username, None);
        assert_eq!(e.source_ip.as_deref(), Some("192.168.1.10"));
    }

    #[test]
    fn parses_access_line_with_xff_uses_forwarded_ip() {
        let line = r#"10.0.0.2 - - [22/Feb/2026:10:00:01 +0000] "GET /admin HTTP/1.1" 404 153 "-" "curl/8.4.0" "203.0.113.44, 10.0.0.2""#;
        let mut state = ParserState::new(true);
        let e = parse_log_line_with_state(&mut state, line)
            .expect("should parse xff access line")
            .expect("expected event");
        assert_eq!(e.raw_kind, "WebAccess");
        assert_eq!(e.source_ip.as_deref(), Some("203.0.113.44"));
        assert_eq!(e.path.as_deref(), Some("/admin"));
    }

    #[test]
    fn xff_is_ignored_when_not_trusted() {
        let line = r#"10.0.0.2 - - [22/Feb/2026:10:00:01 +0000] "GET /admin HTTP/1.1" 404 153 "-" "curl/8.4.0" "203.0.113.44, 10.0.0.2""#;
        let e = parse_single_line(line).expect("should parse line");
        assert_eq!(e.source_ip.as_deref(), Some("10.0.0.2"));
    }

    #[test]
    fn parses_nginx_error_line() {
        let line = r#"2026/02/22 10:00:01 [error] 1234#0: *1 open() "/var/www/html/wp-login.php" failed (2: No such file or directory), client: 198.51.100.24, server: example.com, request: "GET /wp-login.php HTTP/1.1", host: "example.com""#;
        let e = parse_single_line(line).expect("should parse nginx error line");
        assert_eq!(e.raw_kind, "WebError");
        assert_eq!(e.source_ip.as_deref(), Some("198.51.100.24"));
        assert_eq!(e.method.as_deref(), Some("GET"));
        assert_eq!(e.path.as_deref(), Some("/wp-login.php"));
        assert_eq!(e.host.as_deref(), Some("example.com"));
    }

    #[test]
    fn parses_apache_error_line() {
        let line = r#"[Sun Feb 22 10:00:01.123456 2026] [authz_core:error] [pid 1234:tid 5678] [client 198.51.100.25:50312] AH01630: client denied by server configuration: /var/www/html/private"#;
        let e = parse_single_line(line).expect("should parse apache error line");
        assert_eq!(e.raw_kind, "WebError");
        assert_eq!(e.source_ip.as_deref(), Some("198.51.100.25"));
        assert_eq!(e.path.as_deref(), Some("/var/www/html/private"));
    }

    #[test]
    fn invalid_auth_ip_returns_invalid_ip() {
        let line =
            "Jan 10 10:00:01 host sshd[100]: Failed password for admin from not_an_ip port 22 ssh2";
        let err = parse_single_line(line).expect_err("expected invalid ip");
        assert_eq!(err, ParseError::InvalidIp);
    }

    #[test]
    fn invalid_web_ip_returns_invalid_ip() {
        let line =
            r#"not_an_ip - - [22/Feb/2026:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 153"#;
        let err = parse_single_line(line).expect_err("expected invalid ip");
        assert_eq!(err, ParseError::InvalidIp);
    }

    #[test]
    fn parses_iis_w3c_with_fields_header() {
        let mut state = ParserState::default();
        let header = "#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip sc-status cs-username cs(User-Agent)";
        let header_result =
            parse_log_line_with_state(&mut state, header).expect("header should parse");
        assert!(header_result.is_none());

        let data = "2026-02-22 10:00:01 GET /index.html - 192.168.1.10 200 - Mozilla/5.0";
        let event = parse_log_line_with_state(&mut state, data)
            .expect("iis data should parse")
            .expect("expected event");
        assert_eq!(event.raw_kind, "WebAccess");
        assert_eq!(event.source_ip.as_deref(), Some("192.168.1.10"));
        assert_eq!(event.method.as_deref(), Some("GET"));
        assert_eq!(event.path.as_deref(), Some("/index.html"));
        assert_eq!(event.status, Some(200));
        assert_eq!(event.outcome, EventOutcome::Success);
    }

    #[test]
    fn iis_data_before_fields_is_error() {
        let mut state = ParserState::default();
        let data = "2026-02-22 10:00:01 GET /index.html - 192.168.1.10 200 - Mozilla/5.0";
        let err = parse_log_line_with_state(&mut state, data).expect_err("expected parse error");
        assert_eq!(err, ParseError::MissingField);
    }

    #[test]
    fn rejects_unrecognized_line() {
        let line = "this is not a valid log line";
        assert!(parse_single_line(line).is_err());
    }
}
