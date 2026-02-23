use super::DetectionRule;
use crate::detector::{Alert, Severity};
use crate::schema::NormalizedEvent;
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

pub struct WebPathProbeRule {
    threshold: usize,
    window: Duration,
    suspicious_statuses: HashSet<u16>,
    suspicious_path_keywords: Vec<String>,
    max_entities: usize,
    attempts: HashMap<String, Vec<(DateTime<Utc>, String)>>,
}

impl WebPathProbeRule {
    pub fn new(
        threshold: usize,
        window: Duration,
        suspicious_statuses: Vec<u16>,
        suspicious_path_keywords: Vec<String>,
        max_entities: usize,
    ) -> Self {
        Self {
            threshold: threshold.max(1),
            window,
            suspicious_statuses: suspicious_statuses.into_iter().collect(),
            suspicious_path_keywords: suspicious_path_keywords
                .into_iter()
                .map(|keyword| keyword.to_ascii_lowercase())
                .collect(),
            max_entities: max_entities.max(1),
            attempts: HashMap::new(),
        }
    }

    fn normalize_path(path: &str) -> String {
        let lower = path
            .split('?')
            .next()
            .unwrap_or(path)
            .replace('\\', "/")
            .to_ascii_lowercase();

        let mut collapsed = String::with_capacity(lower.len());
        let mut prev_slash = false;
        for ch in lower.chars() {
            if ch == '/' {
                if !prev_slash {
                    collapsed.push(ch);
                }
                prev_slash = true;
            } else {
                prev_slash = false;
                collapsed.push(ch);
            }
        }

        if collapsed.len() > 1 && collapsed.ends_with('/') {
            collapsed.pop();
        }
        collapsed
    }

    fn is_suspicious_path(&self, path: &str) -> bool {
        self.suspicious_path_keywords
            .iter()
            .any(|keyword| path.contains(keyword))
    }

    fn should_track(&self, event: &NormalizedEvent, normalized_path: &str) -> bool {
        match event.raw_kind.as_str() {
            "WebAccess" => {
                let suspicious_status = event
                    .status
                    .is_some_and(|status| self.suspicious_statuses.contains(&status));
                suspicious_status || self.is_suspicious_path(normalized_path)
            }
            "WebError" => self.is_suspicious_path(normalized_path),
            _ => false,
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

impl DetectionRule for WebPathProbeRule {
    fn id(&self) -> &'static str {
        "web_path_probe"
    }

    fn eval(&mut self, event: &NormalizedEvent) -> Option<Alert> {
        if event.raw_kind != "WebAccess" && event.raw_kind != "WebError" {
            return None;
        }

        let (source_ip, path) = match (&event.source_ip, &event.path) {
            (Some(ip), Some(path)) => (ip.clone(), path),
            _ => return None,
        };

        let normalized_path = Self::normalize_path(path);
        if !self.should_track(event, &normalized_path) {
            return None;
        }

        let now = event.timestamp;
        let attempts = self.attempts.entry(source_ip.clone()).or_default();
        attempts.push((now, normalized_path));

        let window_secs = self.window.as_secs() as i64;
        attempts.retain(|(t, _)| now.signed_duration_since(*t).num_seconds() < window_secs);

        let unique_paths: HashSet<String> = attempts.iter().map(|(_, p)| p.clone()).collect();
        if unique_paths.len() >= self.threshold {
            self.evict_if_needed();
            return Some(Alert {
                timestamp: now,
                severity: Severity::High,
                message: format!(
                    "Web path probing detected from {} ({} unique suspicious paths in {} seconds)",
                    source_ip,
                    unique_paths.len(),
                    self.window.as_secs()
                ),
                rule_id: self.id(),
                confidence: Some(unique_paths.len() as f32 / self.threshold as f32),
                dedup_key: Some(format!("web_path_probe:{source_ip}")),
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

    fn web_access_event(ts: &str, ip: &str, path: &str, status: u16) -> NormalizedEvent {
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
            path: Some(path.to_string()),
            status: Some(status),
            bytes: Some(123),
            refererer: None,
            user_agent: Some("Mozilla/5.0".to_string()),
            host: Some("example.com".to_string()),
        }
    }

    fn web_error_event(ts: &str, ip: &str, path: &str) -> NormalizedEvent {
        NormalizedEvent {
            timestamp: DateTime::parse_from_rfc3339(ts)
                .expect("invalid timestamp")
                .with_timezone(&Utc),
            username: None,
            source_ip: Some(ip.to_string()),
            event_type: EventType::Session,
            outcome: EventOutcome::Failure,
            raw_kind: "WebError".to_string(),
            method: Some("GET".to_string()),
            path: Some(path.to_string()),
            status: None,
            bytes: None,
            refererer: None,
            user_agent: None,
            host: Some("example.com".to_string()),
        }
    }

    #[test]
    fn alerts_on_distinct_suspicious_paths() {
        let mut rule = WebPathProbeRule::new(
            3,
            Duration::from_secs(60),
            vec![401, 403, 404],
            vec![
                "admin".to_string(),
                "phpmyadmin".to_string(),
                ".env".to_string(),
            ],
            1000,
        );
        let ip = "203.0.113.10";

        assert!(
            rule.eval(&web_access_event("2026-02-22T10:00:01Z", ip, "/a", 404))
                .is_none()
        );
        assert!(
            rule.eval(&web_access_event("2026-02-22T10:00:10Z", ip, "/b", 404))
                .is_none()
        );

        let alert = rule
            .eval(&web_access_event("2026-02-22T10:00:20Z", ip, "/c", 403))
            .expect("expected alert");
        assert_eq!(alert.rule_id, "web_path_probe");
    }

    #[test]
    fn alerts_on_suspicious_weberror_paths() {
        let mut rule = WebPathProbeRule::new(
            2,
            Duration::from_secs(60),
            vec![401, 403, 404],
            vec!["wp-login".to_string(), "phpmyadmin".to_string()],
            1000,
        );
        let ip = "203.0.113.11";

        assert!(
            rule.eval(&web_error_event(
                "2026-02-22T10:00:01Z",
                ip,
                "/var/www/html/wp-login.php",
            ))
            .is_none()
        );

        let alert = rule
            .eval(&web_error_event(
                "2026-02-22T10:00:02Z",
                ip,
                "/var/www/html/phpmyadmin/index.php",
            ))
            .expect("expected alert");
        assert_eq!(alert.rule_id, "web_path_probe");
    }
}
