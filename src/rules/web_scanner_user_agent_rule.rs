use super::DetectionRule;
use crate::detector::{Alert, Severity};
use crate::schema::NormalizedEvent;
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::time::Duration;

const DEFAULT_SCANNER_SIGNATURES: [&str; 11] = [
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "acunetix",
    "wpscan",
    "nessus",
    "zgrab",
    "gobuster",
    "dirbuster",
    "whatweb",
];

pub struct WebScannerUserAgentRule {
    threshold: usize,
    window: Duration,
    scanner_signatures: Vec<String>,
    max_entities: usize,
    attempts: HashMap<(String, String), Vec<DateTime<Utc>>>,
}

impl WebScannerUserAgentRule {
    pub fn new(
        threshold: usize,
        window: Duration,
        scanner_signatures: Vec<String>,
        max_entities: usize,
    ) -> Self {
        let normalized_signatures = if scanner_signatures.is_empty() {
            DEFAULT_SCANNER_SIGNATURES
                .iter()
                .map(|value| (*value).to_string())
                .collect()
        } else {
            scanner_signatures
        };

        Self {
            threshold: threshold.max(1),
            window,
            scanner_signatures: normalized_signatures
                .into_iter()
                .map(|value| value.to_ascii_lowercase())
                .collect(),
            max_entities: max_entities.max(1),
            attempts: HashMap::new(),
        }
    }

    fn match_signature(&self, user_agent: &str) -> Option<String> {
        let ua_lower = user_agent.to_ascii_lowercase();
        self.scanner_signatures
            .iter()
            .find(|sig| ua_lower.contains(sig.as_str()))
            .cloned()
    }

    fn evict_if_needed(&mut self) {
        while self.attempts.len() > self.max_entities {
            if let Some(key) = self.attempts.keys().next().cloned() {
                self.attempts.remove(&key);
            } else {
                break;
            }
        }
    }
}

impl DetectionRule for WebScannerUserAgentRule {
    fn id(&self) -> &'static str {
        "web_scanner_user_agent"
    }

    fn eval(&mut self, event: &NormalizedEvent) -> Option<Alert> {
        if event.raw_kind != "WebAccess" {
            return None;
        }

        let (source_ip, user_agent) = match (&event.source_ip, &event.user_agent) {
            (Some(ip), Some(user_agent)) => (ip.clone(), user_agent),
            _ => return None,
        };

        let signature = self.match_signature(user_agent)?;
        let key = (source_ip.clone(), signature.clone());

        let now = event.timestamp;
        let attempts = self.attempts.entry(key).or_default();
        attempts.push(now);

        let window_secs = self.window.as_secs() as i64;
        attempts.retain(|t| now.signed_duration_since(*t).num_seconds() < window_secs);

        let count = attempts.len();
        if count >= self.threshold {
            self.evict_if_needed();
            return Some(Alert {
                timestamp: now,
                severity: Severity::High,
                message: format!(
                    "Scanner-like user-agent detected from {} (signature='{}', {} hits in {} seconds)",
                    source_ip,
                    signature,
                    count,
                    self.window.as_secs()
                ),
                rule_id: "web_scanner_user_agent",
                confidence: Some(count as f32 / self.threshold as f32),
                dedup_key: Some(format!(
                    "web_scanner_user_agent:{}:{}",
                    source_ip, signature
                )),
            });
        }

        self.evict_if_needed();
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{EventOutcome, EventType, NormalizedEvent};
    use chrono::{DateTime, Utc};

    fn web_event(ts: &str, ip: &str, user_agent: &str) -> NormalizedEvent {
        NormalizedEvent {
            timestamp: DateTime::parse_from_rfc3339(ts)
                .expect("invalid timestamp")
                .with_timezone(&Utc),
            username: None,
            source_ip: Some(ip.to_string()),
            event_type: EventType::Session,
            outcome: EventOutcome::Failure,
            raw_kind: "WebAccess".to_string(),
            method: Some("GET".to_string()),
            path: Some("/".to_string()),
            status: Some(404),
            bytes: Some(123),
            refererer: None,
            user_agent: Some(user_agent.to_string()),
            host: Some("example.com".to_string()),
        }
    }

    #[test]
    fn alerts_on_scanner_user_agent_threshold() {
        let mut rule = WebScannerUserAgentRule::new(2, Duration::from_secs(60), vec![], 1000);
        let ip = "203.0.113.10";
        let ua = "sqlmap/1.8.2#stable (http://sqlmap.org)";

        assert!(
            rule.eval(&web_event("2026-02-22T10:00:01Z", ip, ua))
                .is_none()
        );

        let alert = rule
            .eval(&web_event("2026-02-22T10:00:10Z", ip, ua))
            .expect("expected alert");
        assert_eq!(alert.rule_id, "web_scanner_user_agent");
    }
}
