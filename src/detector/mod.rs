use crate::config::AppConfig;
use crate::rules::DetectionRule;
use crate::rules::bruteforce_rule::BruteforceRule;
use crate::rules::ip_spray_rule::IpSprayRule;
use crate::rules::web_5xx_burst_rule::Web5xxBurstRule;
use crate::rules::web_path_probe_rule::WebPathProbeRule;
use crate::rules::web_scanner_user_agent_rule::WebScannerUserAgentRule;
use crate::schema::NormalizedEvent;
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::time::Duration;

pub struct AnomalyDetector {
    rules: Vec<Box<dyn DetectionRule>>,
    suppression_window: Duration,
    last_alert_at: HashMap<(String, String), DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Alert {
    pub timestamp: DateTime<Utc>,
    pub severity: Severity,
    pub message: String,
    pub rule_id: &'static str,
    pub confidence: Option<f32>,
    pub dedup_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Severity {
    High,
    Critical,
}

impl AnomalyDetector {
    #[cfg(test)]
    pub fn new(threshold: usize, window: Duration) -> Self {
        let max_entities = 1000usize;
        let suspicious_statuses = vec![401, 403, 404];
        let suspicious_path_keywords = vec![
            "admin".to_string(),
            "phpmyadmin".to_string(),
            ".env".to_string(),
            "wp-login".to_string(),
        ];
        let rules: Vec<Box<dyn DetectionRule>> = vec![
            Box::new(BruteforceRule::new(
                "failed_login",
                "FailedLogin",
                "Failed login",
                threshold,
                window,
                max_entities,
            )),
            Box::new(BruteforceRule::new(
                "invalid_user",
                "InvalidUser",
                "Invalid user",
                threshold,
                window,
                max_entities,
            )),
            Box::new(IpSprayRule::new(threshold, window, max_entities)),
            Box::new(WebPathProbeRule::new(
                threshold,
                window,
                suspicious_statuses,
                suspicious_path_keywords,
                max_entities,
            )),
            Box::new(Web5xxBurstRule::new(threshold, window, max_entities)),
            Box::new(WebScannerUserAgentRule::new(
                threshold,
                window,
                vec![],
                max_entities,
            )),
        ];
        Self {
            rules,
            suppression_window: Duration::from_secs(0),
            last_alert_at: HashMap::new(),
        }
    }

    pub fn from_config(cfg: &AppConfig) -> Self {
        let window = Duration::from_secs(cfg.window_seconds);
        let max_entities = cfg.max_tracked_entities;
        let mut rules: Vec<Box<dyn DetectionRule>> = Vec::new();

        if cfg.rules.bruteforce_failed_login.enabled {
            rules.push(Box::new(BruteforceRule::new(
                "failed_login",
                "FailedLogin",
                "Failed login",
                cfg.rules.bruteforce_failed_login.threshold,
                window,
                max_entities,
            )));
        }

        if cfg.rules.bruteforce_invalid_user.enabled {
            rules.push(Box::new(BruteforceRule::new(
                "invalid_user",
                "InvalidUser",
                "Invalid user",
                cfg.rules.bruteforce_invalid_user.threshold,
                window,
                max_entities,
            )));
        }

        if cfg.rules.ip_spray.enabled {
            rules.push(Box::new(IpSprayRule::new(
                cfg.rules.ip_spray.threshold,
                window,
                max_entities,
            )));
        }

        if cfg.rules.web_path_probe.enabled {
            rules.push(Box::new(WebPathProbeRule::new(
                cfg.rules.web_path_probe.threshold,
                window,
                cfg.web.suspicious_statuses.clone(),
                cfg.web.suspicious_path_keywords.clone(),
                max_entities,
            )));
        }

        if cfg.rules.web_5xx_burst.enabled {
            rules.push(Box::new(Web5xxBurstRule::new(
                cfg.rules.web_5xx_burst.threshold,
                window,
                max_entities,
            )));
        }

        if cfg.rules.web_scanner_user_agent.enabled {
            rules.push(Box::new(WebScannerUserAgentRule::new(
                cfg.rules.web_scanner_user_agent.threshold,
                window,
                cfg.web.scanner_signatures.clone(),
                max_entities,
            )));
        }

        Self {
            rules,
            suppression_window: Duration::from_secs(cfg.alert_suppression_seconds),
            last_alert_at: HashMap::new(),
        }
    }

    fn suppression_key(alert: &Alert) -> (String, String) {
        let key = alert
            .dedup_key
            .clone()
            .unwrap_or_else(|| alert.message.clone());
        (alert.rule_id.to_string(), key)
    }

    fn should_emit(&mut self, alert: &Alert) -> bool {
        if self.suppression_window.is_zero() {
            return true;
        }

        let suppression_secs = self.suppression_window.as_secs() as i64;
        let key = Self::suppression_key(alert);
        if let Some(last) = self.last_alert_at.get(&key) {
            let delta = alert.timestamp.signed_duration_since(*last).num_seconds();
            if delta >= 0 && delta < suppression_secs {
                return false;
            }
        }

        // Keep suppression state bounded by dropping entries older than 10 windows.
        let gc_horizon = suppression_secs.saturating_mul(10);
        self.last_alert_at.retain(|_, last| {
            let age = alert.timestamp.signed_duration_since(*last).num_seconds();
            age <= gc_horizon
        });
        self.last_alert_at.insert(key, alert.timestamp);
        true
    }

    pub fn analyze_entry(&mut self, entry: &NormalizedEvent) -> Option<Alert> {
        for idx in 0..self.rules.len() {
            let alert = {
                let rule = &mut self.rules[idx];
                rule.eval(entry)
            };
            if let Some(alert) = alert
                && self.should_emit(&alert)
            {
                return Some(alert);
            }
        }
        None
    }
}

// Unit tests for AnomalyDetector---------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppConfig, RuleConfig, RulesConfig};
    use crate::schema::{EventOutcome, EventType, NormalizedEvent};
    use chrono::{DateTime, Utc};
    use std::time::Duration;

    fn auth_event(
        ts: &str,
        raw_kind: &str,
        outcome: EventOutcome,
        user: &str,
        ip: &str,
    ) -> NormalizedEvent {
        NormalizedEvent {
            timestamp: DateTime::parse_from_rfc3339(ts)
                .unwrap()
                .with_timezone(&Utc),
            username: Some(user.to_string()),
            source_ip: Some(ip.to_string()),
            event_type: EventType::Authentication,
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

    fn web_event(ts: &str, path: &str, status: u16, user_agent: &str, ip: &str) -> NormalizedEvent {
        NormalizedEvent {
            timestamp: DateTime::parse_from_rfc3339(ts)
                .unwrap()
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
            user_agent: Some(user_agent.to_string()),
            host: Some("example.com".to_string()),
        }
    }

    #[test]
    fn high_after_failed_login_threshold() {
        let mut detector = AnomalyDetector::new(3, Duration::from_secs(60));
        let ip = "192.168.1.50";
        let user = "admin";

        assert!(
            detector
                .analyze_entry(&auth_event(
                    "2026-02-22T10:00:01Z",
                    "FailedLogin",
                    EventOutcome::Failure,
                    user,
                    ip
                ))
                .is_none()
        );
        assert!(
            detector
                .analyze_entry(&auth_event(
                    "2026-02-22T10:00:10Z",
                    "FailedLogin",
                    EventOutcome::Failure,
                    user,
                    ip
                ))
                .is_none()
        );

        let alert = detector
            .analyze_entry(&auth_event(
                "2026-02-22T10:00:20Z",
                "FailedLogin",
                EventOutcome::Failure,
                user,
                ip,
            ))
            .expect("expected High alert");
        assert_eq!(alert.severity, Severity::High);
        assert_eq!(alert.rule_id, "failed_login");
    }

    #[test]
    fn critical_for_ip_spray() {
        let mut detector = AnomalyDetector::new(3, Duration::from_secs(60));
        let ip = "10.10.10.10";

        assert!(
            detector
                .analyze_entry(&auth_event(
                    "2026-02-22T10:00:01Z",
                    "InvalidUser",
                    EventOutcome::Failure,
                    "alice",
                    ip
                ))
                .is_none()
        );
        assert!(
            detector
                .analyze_entry(&auth_event(
                    "2026-02-22T10:00:10Z",
                    "InvalidUser",
                    EventOutcome::Failure,
                    "bob",
                    ip
                ))
                .is_none()
        );

        let alert = detector
            .analyze_entry(&auth_event(
                "2026-02-22T10:00:20Z",
                "InvalidUser",
                EventOutcome::Failure,
                "carol",
                ip,
            ))
            .expect("expected Critical alert");
        assert_eq!(alert.severity, Severity::Critical);
        assert_eq!(alert.rule_id, "ip_spray");
    }

    #[test]
    fn successful_login_resets_failed_counter() {
        let mut detector = AnomalyDetector::new(3, Duration::from_secs(60));
        let ip = "192.168.1.50";
        let user = "admin";

        assert!(
            detector
                .analyze_entry(&auth_event(
                    "2026-02-22T10:00:01Z",
                    "FailedLogin",
                    EventOutcome::Failure,
                    user,
                    ip
                ))
                .is_none()
        );
        assert!(
            detector
                .analyze_entry(&auth_event(
                    "2026-02-22T10:00:10Z",
                    "FailedLogin",
                    EventOutcome::Failure,
                    user,
                    ip
                ))
                .is_none()
        );

        assert!(
            detector
                .analyze_entry(&auth_event(
                    "2026-02-22T10:00:15Z",
                    "SuccessfulLogin",
                    EventOutcome::Success,
                    user,
                    ip
                ))
                .is_none()
        );

        assert!(
            detector
                .analyze_entry(&auth_event(
                    "2026-02-22T10:00:20Z",
                    "FailedLogin",
                    EventOutcome::Failure,
                    user,
                    ip
                ))
                .is_none()
        );
    }

    #[test]
    fn web_rules_trigger_path_probe() {
        let cfg = AppConfig {
            window_seconds: 60,
            alert_suppression_seconds: 30,
            max_tracked_entities: 1000,
            trust_x_forwarded_for: false,
            web: crate::config::WebConfig {
                suspicious_statuses: vec![401, 403, 404],
                suspicious_path_keywords: vec![
                    "admin".to_string(),
                    "phpmyadmin".to_string(),
                    ".env".to_string(),
                ],
                scanner_signatures: vec!["sqlmap".to_string()],
            },
            rules: RulesConfig {
                bruteforce_failed_login: RuleConfig {
                    enabled: false,
                    threshold: 1000,
                },
                bruteforce_invalid_user: RuleConfig {
                    enabled: false,
                    threshold: 1000,
                },
                ip_spray: RuleConfig {
                    enabled: false,
                    threshold: 1000,
                },
                web_path_probe: RuleConfig {
                    enabled: true,
                    threshold: 3,
                },
                web_5xx_burst: RuleConfig {
                    enabled: false,
                    threshold: 1000,
                },
                web_scanner_user_agent: RuleConfig {
                    enabled: false,
                    threshold: 1000,
                },
            },
        };

        let mut detector = AnomalyDetector::from_config(&cfg);

        assert!(
            detector
                .analyze_entry(&web_event(
                    "2026-02-22T10:00:01Z",
                    "/admin",
                    404,
                    "Mozilla/5.0",
                    "203.0.113.10"
                ))
                .is_none()
        );

        assert!(
            detector
                .analyze_entry(&web_event(
                    "2026-02-22T10:00:02Z",
                    "/phpmyadmin",
                    404,
                    "Mozilla/5.0",
                    "203.0.113.10"
                ))
                .is_none()
        );

        let alert = detector
            .analyze_entry(&web_event(
                "2026-02-22T10:00:03Z",
                "/.env",
                403,
                "Mozilla/5.0",
                "203.0.113.10",
            ))
            .expect("expected path probe alert");

        assert_eq!(alert.rule_id, "web_path_probe");
    }

    #[test]
    fn suppresses_duplicate_alerts_within_window() {
        let mut cfg = AppConfig {
            alert_suppression_seconds: 30,
            max_tracked_entities: 1000,
            ..AppConfig::default()
        };
        cfg.rules.bruteforce_failed_login.enabled = false;
        cfg.rules.bruteforce_invalid_user.enabled = false;
        cfg.rules.ip_spray.enabled = false;
        cfg.rules.web_5xx_burst.enabled = false;
        cfg.rules.web_scanner_user_agent.enabled = false;
        cfg.rules.web_path_probe.enabled = true;
        cfg.rules.web_path_probe.threshold = 2;

        let mut detector = AnomalyDetector::from_config(&cfg);

        assert!(
            detector
                .analyze_entry(&web_event(
                    "2026-02-22T10:00:01Z",
                    "/admin",
                    404,
                    "Mozilla/5.0",
                    "203.0.113.20"
                ))
                .is_none()
        );

        let first = detector
            .analyze_entry(&web_event(
                "2026-02-22T10:00:02Z",
                "/phpmyadmin",
                404,
                "Mozilla/5.0",
                "203.0.113.20",
            ))
            .expect("expected first alert");
        assert_eq!(first.rule_id, "web_path_probe");

        // Third suspicious path still exceeds threshold, but it is suppressed due to cooldown.
        assert!(
            detector
                .analyze_entry(&web_event(
                    "2026-02-22T10:00:05Z",
                    "/.env",
                    403,
                    "Mozilla/5.0",
                    "203.0.113.20"
                ))
                .is_none()
        );
    }
}
