use super::DetectionRule;
use crate::detector::{Alert, Severity};
use crate::schema::{EventOutcome, EventType, NormalizedEvent};
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

pub struct IpSprayRule {
    threshold: usize,
    window: Duration,
    max_entities: usize,
    attempts: HashMap<String, Vec<(DateTime<Utc>, String)>>,
}

impl IpSprayRule {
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

impl DetectionRule for IpSprayRule {
    fn id(&self) -> &'static str {
        "ip_spray"
    }

    fn eval(&mut self, event: &NormalizedEvent) -> Option<Alert> {
        if event.event_type != EventType::Authentication || event.outcome != EventOutcome::Failure {
            return None;
        }

        let (username, ip_address) = match (&event.username, &event.source_ip) {
            (Some(user), Some(ip)) => (user.clone(), ip.clone()),
            _ => return None,
        };

        let now = event.timestamp;

        let attempts = self.attempts.entry(ip_address.clone()).or_default();
        attempts.push((now, username));

        let window_secs = self.window.as_secs() as i64;
        attempts.retain(|&(t, _)| now.signed_duration_since(t).num_seconds() < window_secs);

        let unique_users: HashSet<String> = attempts.iter().map(|(_, u)| u.clone()).collect();
        if unique_users.len() >= self.threshold {
            self.evict_if_needed();
            return Some(Alert {
                timestamp: now,
                severity: Severity::Critical,
                message: format!(
                    "IP spray detected from {} with {} unique usernames",
                    ip_address,
                    unique_users.len()
                ),
                rule_id: self.id(),
                confidence: Some(unique_users.len() as f32 / self.threshold as f32),
                dedup_key: Some(format!("ip_spray:{ip_address}")),
            });
        }
        self.evict_if_needed();
        None
    }
}
