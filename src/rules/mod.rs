use crate::detector::Alert;
use crate::schema::NormalizedEvent;
pub mod bruteforce_rule;
pub mod ip_spray_rule;
pub mod web_5xx_burst_rule;
pub mod web_path_probe_rule;
pub mod web_scanner_user_agent_rule;

pub trait DetectionRule: Send {
    fn id(&self) -> &'static str;
    fn eval(&mut self, event: &NormalizedEvent) -> Option<Alert>;
}
