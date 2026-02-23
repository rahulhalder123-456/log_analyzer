use serde::Deserialize;
use std::fs;
use std::io::ErrorKind;

#[derive(Debug, Deserialize, Clone)]
#[serde(default)]
pub struct AppConfig {
    pub window_seconds: u64,
    pub alert_suppression_seconds: u64,
    pub max_tracked_entities: usize,
    pub trust_x_forwarded_for: bool,
    pub web: WebConfig,
    pub rules: RulesConfig,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(default)]
pub struct WebConfig {
    pub suspicious_statuses: Vec<u16>,
    pub suspicious_path_keywords: Vec<String>,
    pub scanner_signatures: Vec<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(default)]
pub struct RulesConfig {
    pub bruteforce_failed_login: RuleConfig,
    pub bruteforce_invalid_user: RuleConfig,
    pub ip_spray: RuleConfig,
    pub web_path_probe: RuleConfig,
    pub web_5xx_burst: RuleConfig,
    pub web_scanner_user_agent: RuleConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RuleConfig {
    pub enabled: bool,
    pub threshold: usize,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            window_seconds: 60,
            alert_suppression_seconds: 30,
            max_tracked_entities: 50_000,
            trust_x_forwarded_for: false,
            web: WebConfig::default(),
            rules: RulesConfig::default(),
        }
    }
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            suspicious_statuses: vec![401, 403, 404],
            suspicious_path_keywords: vec![
                "wp-admin".to_string(),
                "wp-login".to_string(),
                "phpmyadmin".to_string(),
                ".env".to_string(),
                ".git".to_string(),
                "admin".to_string(),
                "shell".to_string(),
                "config".to_string(),
            ],
            scanner_signatures: vec![
                "sqlmap".to_string(),
                "nikto".to_string(),
                "nmap".to_string(),
                "masscan".to_string(),
                "acunetix".to_string(),
                "wpscan".to_string(),
                "nessus".to_string(),
                "zgrab".to_string(),
                "gobuster".to_string(),
                "dirbuster".to_string(),
                "whatweb".to_string(),
            ],
        }
    }
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            bruteforce_failed_login: RuleConfig {
                enabled: true,
                threshold: 5,
            },
            bruteforce_invalid_user: RuleConfig {
                enabled: true,
                threshold: 5,
            },
            ip_spray: RuleConfig {
                enabled: true,
                threshold: 5,
            },
            web_path_probe: RuleConfig {
                enabled: true,
                threshold: 20,
            },
            web_5xx_burst: RuleConfig {
                enabled: true,
                threshold: 15,
            },
            web_scanner_user_agent: RuleConfig {
                enabled: true,
                threshold: 2,
            },
        }
    }
}

impl Default for RuleConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            threshold: 5,
        }
    }
}

pub fn load_config(path: &str) -> AppConfig {
    match fs::read_to_string(path) {
        Ok(content) => toml::from_str::<AppConfig>(&content).unwrap_or_else(|e| {
            eprintln!("Invalid config at {}: {}. Using defaults.", path, e);
            AppConfig::default()
        }),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            eprintln!("Config {} not found. Using defaults.", path);
            AppConfig::default()
        }
        Err(e) => {
            eprintln!("Failed to read config {}: {}. Using defaults.", path, e);
            AppConfig::default()
        }
    }
}
