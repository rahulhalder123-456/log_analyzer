use super::DetectionRule;
use crate::detector::{Alert, Severity};
use crate::schema::NormalizedEvent;
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::time::Duration;

pub struct Web5xxBurstRule {
    threshold: usize,
    window: Duration,
    max_entities: usize,
    attempts: HashMap<String, Vec<DateTime<Utc>>>,
}

impl Web5xxBurstRule {
    pub fn new(threshold: usize, window: Duration, max_entities: usize) -> Self {
        Self {
            threshold: threshold.max(1),
            window,
            max_entities: max_entities.max(1),
            attempts: HashMap::new(),
        }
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

impl DetectionRule for Web5xxBurstRule {
    fn id(&self) -> &'static str {
        "web_5xx_burst"
    }

    fn eval(&mut self, event: &NormalizedEvent) -> Option<Alert> {
        if event.raw_kind != "WebAccess" {
            return None;
        }

        let (source_ip, status) = match (&event.source_ip, event.status) {
            (Some(ip), Some(status)) => (ip.clone(), status),
            _ => return None,
        };

        if !(500..600).contains(&status) {
            return None;
        }

        let now = event.timestamp;
        let attempts = self.attempts.entry(source_ip.clone()).or_default();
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
                    "5xx burst detected from {} ({} responses in {} seconds)",
                    source_ip,
                    count,
                    self.window.as_secs()
                ),
                rule_id: "web_5xx_burst",
                confidence: Some(count as f32 / self.threshold as f32),
                dedup_key: Some(format!("web_5xx_burst:{source_ip}")),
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

    fn web_event(ts: &str, ip: &str, status: u16) -> NormalizedEvent {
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
            status: Some(status),
            bytes: Some(123),
            refererer: None,
            user_agent: Some("Mozilla/5.0".to_string()),
            host: Some("example.com".to_string()),
        }
    }

    #[test]
    fn alerts_on_5xx_burst() {
        let mut rule = Web5xxBurstRule::new(2, Duration::from_secs(60), 1000);
        let ip = "203.0.113.10";

        assert!(
            rule.eval(&web_event("2026-02-22T10:00:01Z", ip, 500))
                .is_none()
        );

        let alert = rule
            .eval(&web_event("2026-02-22T10:00:10Z", ip, 503))
            .expect("expected alert");
        assert_eq!(alert.rule_id, "web_5xx_burst");
    }
}
