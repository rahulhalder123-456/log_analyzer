use chrono::{DateTime, Utc};

#[derive(Debug, Clone, PartialEq)]
pub enum EventOutcome {
    Success,
    Failure,
    Unknown,
}

#[derive(Debug, Clone, PartialEq)]
pub enum EventType {
    Authentication,
    Session,
    Privilege,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct NormalizedEvent {
    pub timestamp: DateTime<Utc>,
    pub username: Option<String>,
    pub source_ip: Option<String>,
    pub event_type: EventType,
    pub outcome: EventOutcome,
    pub raw_kind: String,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    pub bytes: Option<u64>,
    pub refererer: Option<String>,
    pub user_agent: Option<String>,
    pub host: Option<String>,
}
