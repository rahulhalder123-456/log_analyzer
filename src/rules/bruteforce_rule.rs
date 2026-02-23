use super::DetectionRule;
use crate::detector::{Alert, Severity};
use crate::schema::{EventOutcome, EventType, NormalizedEvent};
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::time::Duration;

pub struct BruteforceRule {
    id: &'static str,
    raw_kind: &'static str,
    label: &'static str,
    threshold: usize,
    window: Duration,
    max_entities: usize,
    attempts: HashMap<(String, String), Vec<DateTime<Utc>>>,
}

impl BruteforceRule {
    pub fn new(
        id: &'static str,
        raw_kind: &'static str,
        label: &'static str,
        threshold: usize,
        window: Duration,
        max_entities: usize,
    ) -> Self {
        Self {
            id,
            raw_kind,
            label,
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
impl DetectionRule for BruteforceRule {
    fn id(&self) -> &'static str {
        self.id
    }

    fn eval(&mut self, event: &NormalizedEvent) -> Option<Alert> {
        if event.event_type == EventType::Authentication && event.outcome == EventOutcome::Success {
            if let (Some(username), Some(ip_address)) = (&event.username, &event.source_ip) {
                self.attempts
                    .remove(&(username.clone(), ip_address.clone()));
            }
            return None;
        }

        if event.event_type != EventType::Authentication
            || event.outcome != EventOutcome::Failure
            || event.raw_kind != self.raw_kind
        {
            return None;
        }

        let (username, ip_address) = match (&event.username, &event.source_ip) {
            (Some(u), Some(ip)) => (u.clone(), ip.clone()),
            _ => return None,
        };

        let key = (username.clone(), ip_address.clone());
        let times = self.attempts.entry(key).or_default();

        let now = event.timestamp;
        times.push(now);

        let window_secs = self.window.as_secs() as i64;
        times.retain(|&t| now.signed_duration_since(t).num_seconds() < window_secs);
        if times.len() >= self.threshold {
            return Some(Alert {
                timestamp: now,
                severity: Severity::High,
                message: format!(
                    "{} detected for {} from {} ({} attempts in {} seconds)",
                    self.label,
                    username,
                    ip_address,
                    times.len(),
                    self.window.as_secs()
                ),
                rule_id: self.id,
                confidence: Some(times.len() as f32 / self.threshold as f32),
                dedup_key: Some(format!("{}:{}:{}", self.id, username, ip_address)),
            });
        }

        self.evict_if_needed();
        None
    }
}
