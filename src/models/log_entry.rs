use chrono::{DateTime, Utc};
#[derive(Debug, Clone, PartialEq)]
pub enum EventType {
    Login,
    Logout,
    FailedLogin,
    SudoUsage,
    SuccessfulLogin,
    InvalidUser,
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub timestamp: DateTime<Utc>,
    pub username: Option<String>,
    pub ip_address: Option<String>,
    pub event_type: EventType,
}
