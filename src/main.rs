use clap::Parser;
use serde::Serialize;
use std::io::BufRead;

mod detector;
mod models;
mod parser;
mod reader;

use detector::AnomalyDetector;
use parser::{ParserState, parse_log_line_with_state};
use reader::read_log_file;

mod rules;
mod schema;

mod config;
use config::load_config;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OutputMode {
    Text,
    Json,
}

impl OutputMode {
    fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("text") {
            Some(Self::Text)
        } else if value.eq_ignore_ascii_case("json") {
            Some(Self::Json)
        } else {
            None
        }
    }
}

#[derive(Serialize)]
struct AlertOut<'a> {
    kind: &'static str,
    timestamp: String,
    severity: &'a str,
    message: &'a str,
    rule_id: &'a str,
    confidence: Option<f32>,
    dedup_key: Option<&'a str>,
}

#[derive(Serialize)]
struct SummaryOut {
    kind: &'static str,
    total_lines: u64,
    parsed_lines: u64,
    parser_errors: u64,
    alerts: u64,
    read_errors: u64,
}

#[derive(Serialize)]
struct ParseErrorBreakdownOut {
    kind: &'static str,
    missing_fields: u64,
    bad_timestamp: u64,
    unknown_event: u64,
    invalid_ip: u64,
}

fn severity_str(severity: &detector::Severity) -> &'static str {
    match severity {
        detector::Severity::High => "High",
        detector::Severity::Critical => "Critical",
    }
}

#[derive(Parser, Debug)]
#[command(name = "mini-ids")]
#[command(about = "A simple intrusion detection engine")]
#[command(version = "1.0")]
struct Cli {
    /// Path to log file
    #[arg(short, long)]
    file: String,

    /// Path to config file
    #[arg(short, long, default_value = "rules.toml")]
    config: String,

    /// Output format: text | json
    #[arg(long, default_value = "text")]
    output: String,
}

fn main() {
    // Parse CLI arguments
    let cli = Cli::parse();

    let output_mode = match OutputMode::parse(&cli.output) {
        Some(mode) => mode,
        None => {
            eprintln!(
                "Invalid --output value '{}'. Allowed values: text, json",
                cli.output
            );
            std::process::exit(2);
        }
    };

    // Load configuration
    let cfg = load_config(&cli.config);

    // Initialize detector
    let mut detector = AnomalyDetector::from_config(&cfg);

    // Open log file
    let reader = match read_log_file(&cli.file) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Failed to open file {}: {}", cli.file, e);
            return;
        }
    };

    // Process log lines

    let mut total_lines: u64 = 0;
    let mut parsed_lines: u64 = 0;
    let mut parser_errors: u64 = 0;
    let mut alerts_count: u64 = 0;
    let mut read_errors: u64 = 0;

    let mut err_missing_fields = 0u64;
    let mut err_bad_timestamp = 0u64;
    let mut err_unknown_event = 0u64;
    let mut err_invalid_ip = 0u64;
    let mut parser_state = ParserState::new(cfg.trust_x_forwarded_for);

    for line in reader.lines() {
        total_lines += 1;
        match line {
            Ok(content) => match parse_log_line_with_state(&mut parser_state, &content) {
                Ok(Some(entry)) => {
                    parsed_lines += 1;
                    if let Some(alert) = detector.analyze_entry(&entry) {
                        alerts_count += 1;
                        match output_mode {
                            OutputMode::Text => {
                                println!(
                                    "[{:?}] {} - {} (rule_id={}, confidence={:?}, dedup_key={:?})",
                                    alert.severity,
                                    alert.timestamp,
                                    alert.message,
                                    alert.rule_id,
                                    alert.confidence,
                                    alert.dedup_key
                                );
                            }
                            OutputMode::Json => {
                                let out = AlertOut {
                                    kind: "alert",
                                    timestamp: alert.timestamp.to_rfc3339(),
                                    severity: severity_str(&alert.severity),
                                    message: &alert.message,
                                    rule_id: alert.rule_id,
                                    confidence: alert.confidence,
                                    dedup_key: alert.dedup_key.as_deref(),
                                };
                                println!(
                                    "{}",
                                    serde_json::to_string(&out)
                                        .expect("failed to serialize alert output")
                                );
                            }
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    parser_errors += 1;
                    match e {
                        parser::ParseError::MissingField => err_missing_fields += 1,
                        parser::ParseError::InvalidTimestamp => err_bad_timestamp += 1,
                        parser::ParseError::UnknownEvent => err_unknown_event += 1,
                        parser::ParseError::InvalidIp => err_invalid_ip += 1,
                    }
                    eprintln!("Failed to parse line: {}. Error: {:?}", content, e);
                }
            },
            Err(e) => {
                read_errors += 1;
                eprintln!("Error reading line: {}", e);
            }
        }
    }

    match output_mode {
        OutputMode::Text => {
            println!(
                "Summary: total_lines={}, parsed_lines={}, parser_errors={}, alerts={}, read_errors={}",
                total_lines, parsed_lines, parser_errors, alerts_count, read_errors
            );

            println!(
                "Parser error breakdown: missing_fields={}, bad_timestamp={}, unknown_event={}, invalid_ip={}",
                err_missing_fields, err_bad_timestamp, err_unknown_event, err_invalid_ip
            );
        }
        OutputMode::Json => {
            let summary = SummaryOut {
                kind: "summary",
                total_lines,
                parsed_lines,
                parser_errors,
                alerts: alerts_count,
                read_errors,
            };
            println!(
                "{}",
                serde_json::to_string(&summary).expect("failed to serialize summary output")
            );

            let breakdown = ParseErrorBreakdownOut {
                kind: "parse_error_breakdown",
                missing_fields: err_missing_fields,
                bad_timestamp: err_bad_timestamp,
                unknown_event: err_unknown_event,
                invalid_ip: err_invalid_ip,
            };
            println!(
                "{}",
                serde_json::to_string(&breakdown)
                    .expect("failed to serialize parse error breakdown output")
            );
        }
    }
}
