use super::{ParseError, ParserState, parse_ip};
use crate::schema::{EventOutcome, EventType, NormalizedEvent};
use chrono::{DateTime, NaiveDateTime, Utc};
use once_cell::sync::Lazy;
use regex::Regex;

static WEB_ACCESS_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<timestamp>[^\]]+)\]\s+"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<size>\S+)(?:\s+"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?(?:\s+"(?P<xff>[^"]*)")?\s*$"#,
    )
    .expect("invalid WEB_ACCESS_RE")
});

static APACHE_ERROR_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"^\[(?P<timestamp>[^\]]+)\]\s+\[(?P<level>[^\]]+)\]\s+(?P<message>.+)$"#)
        .expect("invalid APACHE_ERROR_RE")
});

static APACHE_CLIENT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"\[client\s+(?P<client>[^\]]+)\]"#).expect("invalid APACHE_CLIENT_RE")
});

static NGINX_ERROR_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"^(?P<date>\d{4}/\d{2}/\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+\[(?P<level>[^\]]+)\]\s+\d+#\d+:\s+(?:\*\d+\s+)?(?P<tail>.+)$"#,
    )
    .expect("invalid NGINX_ERROR_RE")
});

static NGINX_CLIENT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:^|,\s+)client:\s+(?P<client>[^,]+)").expect("invalid NGINX_CLIENT_RE")
});

static NGINX_REQUEST_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"request:\s+"(?P<request>[^"]*)""#).expect("invalid NGINX_REQUEST_RE")
});

static NGINX_HOST_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"host:\s+"(?P<host>[^"]*)""#).expect("invalid NGINX_HOST_RE"));

fn parse_web_timestamp(value: &str) -> Result<DateTime<Utc>, ParseError> {
    DateTime::parse_from_str(value, "%d/%b/%Y:%H:%M:%S %z")
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| ParseError::InvalidTimestamp)
}

fn outcome_from_status(status: u16) -> EventOutcome {
    if (400..600).contains(&status) {
        EventOutcome::Failure
    } else if (100..400).contains(&status) {
        EventOutcome::Success
    } else {
        EventOutcome::Unknown
    }
}

fn parse_request(request: &str) -> (Option<String>, Option<String>) {
    if request == "-" || request.is_empty() {
        return (None, None);
    }

    let mut parts = request.split_whitespace();
    let method = parts.next().map(|v| v.to_string());
    let path = parts.next().map(|v| v.to_string());
    (method, path)
}

fn parse_forwarded_ip_list(value: &str) -> Option<String> {
    value
        .split(',')
        .map(str::trim)
        .find_map(|candidate| parse_ip(candidate).ok())
}

fn resolve_source_ip(
    remote_ip: &str,
    xff: Option<&str>,
    trust_x_forwarded_for: bool,
) -> Result<String, ParseError> {
    if trust_x_forwarded_for
        && let Some(xff_value) = xff
        && let Some(forwarded_ip) = parse_forwarded_ip_list(xff_value)
    {
        return Ok(forwarded_ip);
    }
    parse_ip(remote_ip)
}

pub fn parse_apache_nginx_line(
    line: &str,
    trust_x_forwarded_for: bool,
) -> Result<NormalizedEvent, ParseError> {
    let caps = WEB_ACCESS_RE
        .captures(line)
        .ok_or(ParseError::UnknownEvent)?;

    let remote_ip = caps
        .name("ip")
        .map(|m| m.as_str())
        .ok_or(ParseError::MissingField)?;
    let xff = caps.name("xff").map(|m| m.as_str());
    let source_ip = Some(resolve_source_ip(remote_ip, xff, trust_x_forwarded_for)?);

    let timestamp = caps
        .name("timestamp")
        .map(|m| m.as_str())
        .ok_or(ParseError::MissingField)
        .and_then(parse_web_timestamp)?;

    let status: u16 = caps
        .name("status")
        .map(|m| m.as_str())
        .ok_or(ParseError::MissingField)?
        .parse()
        .map_err(|_| ParseError::MissingField)?;

    let request = caps
        .name("request")
        .map(|m| m.as_str())
        .ok_or(ParseError::MissingField)?;
    let (method, path) = parse_request(request);

    let size_raw = caps
        .name("size")
        .map(|m| m.as_str())
        .ok_or(ParseError::MissingField)?;
    let bytes = if size_raw == "-" {
        None
    } else {
        Some(
            size_raw
                .parse::<u64>()
                .map_err(|_| ParseError::MissingField)?,
        )
    };

    let refererer = caps.name("referer").and_then(|m| {
        let value = m.as_str();
        (value != "-" && !value.is_empty()).then(|| value.to_string())
    });
    let user_agent = caps.name("agent").and_then(|m| {
        let value = m.as_str();
        (value != "-" && !value.is_empty()).then(|| value.to_string())
    });

    let outcome = outcome_from_status(status);

    let username = caps
        .name("user")
        .map(|m| m.as_str())
        .and_then(|value| (value != "-").then(|| value.to_string()));

    Ok(NormalizedEvent {
        timestamp,
        username,
        source_ip,
        event_type: EventType::Session,
        outcome,
        raw_kind: "WebAccess".to_string(),
        method,
        path,
        status: Some(status),
        bytes,
        refererer,
        user_agent,
        host: None,
    })
}

pub fn parse_apache_error_line(line: &str) -> Result<NormalizedEvent, ParseError> {
    let caps = APACHE_ERROR_RE
        .captures(line)
        .ok_or(ParseError::UnknownEvent)?;

    let timestamp_raw = caps
        .name("timestamp")
        .map(|m| m.as_str())
        .ok_or(ParseError::MissingField)?;
    let timestamp = NaiveDateTime::parse_from_str(timestamp_raw, "%a %b %d %H:%M:%S%.f %Y")
        .or_else(|_| NaiveDateTime::parse_from_str(timestamp_raw, "%a %b %d %H:%M:%S %Y"))
        .map(|naive| DateTime::from_naive_utc_and_offset(naive, Utc))
        .map_err(|_| ParseError::InvalidTimestamp)?;

    let client_raw = APACHE_CLIENT_RE
        .captures(line)
        .and_then(|m| m.name("client").map(|v| v.as_str()));
    let source_ip = match client_raw {
        Some(client) => {
            let ip_token = client
                .split_once(':')
                .map(|(ip, _)| ip)
                .unwrap_or(client)
                .trim();
            if ip_token.is_empty() {
                None
            } else {
                Some(parse_ip(ip_token)?)
            }
        }
        None => None,
    };

    let level = caps
        .name("level")
        .map(|m| m.as_str().to_ascii_lowercase())
        .unwrap_or_else(|| "error".to_string());
    let outcome = if level.contains("error")
        || level.contains("crit")
        || level.contains("alert")
        || level.contains("emerg")
    {
        EventOutcome::Failure
    } else {
        EventOutcome::Unknown
    };

    let message = caps
        .name("message")
        .map(|m| m.as_str())
        .ok_or(ParseError::MissingField)?;

    let path = message
        .rsplit_once(": ")
        .map(|(_, path_candidate)| path_candidate.trim().to_string())
        .filter(|candidate| candidate.starts_with('/'));

    Ok(NormalizedEvent {
        timestamp,
        username: None,
        source_ip,
        event_type: EventType::Session,
        outcome,
        raw_kind: "WebError".to_string(),
        method: None,
        path,
        status: None,
        bytes: None,
        refererer: None,
        user_agent: None,
        host: None,
    })
}

pub fn parse_nginx_error_line(line: &str) -> Result<NormalizedEvent, ParseError> {
    let caps = NGINX_ERROR_RE
        .captures(line)
        .ok_or(ParseError::UnknownEvent)?;

    let date = caps
        .name("date")
        .map(|m| m.as_str())
        .ok_or(ParseError::MissingField)?;
    let time = caps
        .name("time")
        .map(|m| m.as_str())
        .ok_or(ParseError::MissingField)?;
    let timestamp = NaiveDateTime::parse_from_str(&format!("{date} {time}"), "%Y/%m/%d %H:%M:%S")
        .map(|naive| DateTime::from_naive_utc_and_offset(naive, Utc))
        .map_err(|_| ParseError::InvalidTimestamp)?;

    let tail = caps
        .name("tail")
        .map(|m| m.as_str())
        .ok_or(ParseError::MissingField)?;

    let source_ip = NGINX_CLIENT_RE
        .captures(tail)
        .and_then(|m| m.name("client").map(|v| v.as_str().trim().to_string()))
        .map(|ip| parse_ip(&ip))
        .transpose()?;

    let level = caps
        .name("level")
        .map(|m| m.as_str().to_ascii_lowercase())
        .unwrap_or_else(|| "error".to_string());
    let outcome = if level.contains("error")
        || level.contains("crit")
        || level.contains("alert")
        || level.contains("emerg")
    {
        EventOutcome::Failure
    } else {
        EventOutcome::Unknown
    };

    let request = NGINX_REQUEST_RE
        .captures(tail)
        .and_then(|m| m.name("request").map(|v| v.as_str()))
        .unwrap_or("-");
    let (method, path) = parse_request(request);
    let host = NGINX_HOST_RE
        .captures(tail)
        .and_then(|m| m.name("host").map(|v| v.as_str()))
        .and_then(|value| (value != "-" && !value.is_empty()).then(|| value.to_string()));

    Ok(NormalizedEvent {
        timestamp,
        username: None,
        source_ip,
        event_type: EventType::Session,
        outcome,
        raw_kind: "WebError".to_string(),
        method,
        path,
        status: None,
        bytes: None,
        refererer: None,
        user_agent: None,
        host,
    })
}

fn iis_index(fields: &[String], name: &str) -> Option<usize> {
    fields
        .iter()
        .position(|field| field.eq_ignore_ascii_case(name))
}

fn iis_token<'a>(parts: &'a [&'a str], fields: &[String], name: &str) -> Option<&'a str> {
    iis_index(fields, name).and_then(|idx| parts.get(idx).copied())
}

fn iis_optional_value(value: Option<&str>) -> Option<String> {
    value.and_then(|v| (v != "-" && !v.is_empty()).then(|| v.to_string()))
}

pub fn parse_iis_w3c_line_with_state(
    state: &mut ParserState,
    line: &str,
) -> Result<Option<NormalizedEvent>, ParseError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    if let Some(fields_line) = trimmed.strip_prefix("#Fields:") {
        let fields = fields_line
            .split_whitespace()
            .map(|s| s.to_string())
            .collect::<Vec<_>>();
        if fields.is_empty() {
            return Err(ParseError::MissingField);
        }
        state.iis_fields = Some(fields);
        return Ok(None);
    }

    if trimmed.starts_with('#') {
        return Ok(None);
    }

    let fields = state.iis_fields.as_ref().ok_or(ParseError::MissingField)?;
    let parts = trimmed.split_whitespace().collect::<Vec<_>>();
    if parts.len() < fields.len() {
        return Err(ParseError::MissingField);
    }

    let date = iis_token(&parts, fields, "date").ok_or(ParseError::MissingField)?;
    let time = iis_token(&parts, fields, "time").ok_or(ParseError::MissingField)?;
    let timestamp = NaiveDateTime::parse_from_str(&format!("{date} {time}"), "%Y-%m-%d %H:%M:%S")
        .map(|naive| DateTime::from_naive_utc_and_offset(naive, Utc))
        .map_err(|_| ParseError::InvalidTimestamp)?;

    let method = iis_optional_value(iis_token(&parts, fields, "cs-method"));
    let uri_stem = iis_optional_value(iis_token(&parts, fields, "cs-uri-stem"));
    let uri_query = iis_optional_value(iis_token(&parts, fields, "cs-uri-query"));
    let path = match (uri_stem, uri_query) {
        (Some(stem), Some(query)) if query != "-" => Some(format!("{stem}?{query}")),
        (Some(stem), _) => Some(stem),
        _ => None,
    };

    let remote_ip = iis_token(&parts, fields, "c-ip").ok_or(ParseError::MissingField)?;
    let xff = iis_token(&parts, fields, "cs(X-Forwarded-For)")
        .or_else(|| iis_token(&parts, fields, "x-forwarded-for"));
    let source_ip = Some(resolve_source_ip(
        remote_ip,
        xff,
        state.trust_x_forwarded_for,
    )?);

    let status = iis_token(&parts, fields, "sc-status")
        .ok_or(ParseError::MissingField)?
        .parse::<u16>()
        .map_err(|_| ParseError::MissingField)?;

    let bytes = iis_optional_value(iis_token(&parts, fields, "sc-bytes"))
        .map(|v| v.parse::<u64>().map_err(|_| ParseError::MissingField))
        .transpose()?;

    let username = iis_optional_value(iis_token(&parts, fields, "cs-username"));
    let user_agent = iis_optional_value(iis_token(&parts, fields, "cs(User-Agent)"));
    let host = iis_optional_value(iis_token(&parts, fields, "cs-host"));

    Ok(Some(NormalizedEvent {
        timestamp,
        username,
        source_ip,
        event_type: EventType::Session,
        outcome: outcome_from_status(status),
        raw_kind: "WebAccess".to_string(),
        method,
        path,
        status: Some(status),
        bytes,
        refererer: None,
        user_agent,
        host,
    }))
}
