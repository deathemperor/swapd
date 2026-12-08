//! What `agy usage --json` says, as usage windows.
//!
//! Antigravity meters model groups apart, each on a 5-hour and a weekly
//! limit. The Gemini group is what the product runs on, so it fills the
//! account-wide pair; every other group becomes named windows of its own,
//! which gate an account only when the `models` setting names them.

use serde::Deserialize;

use crate::contract::{Window, WindowKind};
use crate::core::poll_policy::parse_reset_ts;
use crate::driver::claude::usage::pace_fields;
use crate::driver::{DriverError, Usage};

#[derive(Deserialize)]
struct Reply {
    status: String,
    command: Command,
}

#[derive(Deserialize)]
struct Command {
    data: Data,
}

#[derive(Deserialize)]
struct Data {
    #[serde(default)]
    groups: Vec<Group>,
}

#[derive(Deserialize)]
struct Group {
    #[serde(default)]
    name: String,
    #[serde(default)]
    buckets: Vec<Bucket>,
}

#[derive(Deserialize)]
struct Bucket {
    id: String,
    #[serde(default)]
    window: String,
    remaining_fraction: Option<f64>,
    reset_time: Option<String>,
}

pub fn parse(stdout: &str, fetched_at: f64) -> Result<Usage, DriverError> {
    let malformed = || DriverError::Http("usage: malformed response".to_string());
    let reply: Reply = serde_json::from_str(stdout.trim()).map_err(|_| malformed())?;
    if reply.status != "SUCCESS" {
        return Err(malformed());
    }
    let windows: Vec<Window> = reply
        .command
        .data
        .groups
        .iter()
        .flat_map(|group| {
            group
                .buckets
                .iter()
                .filter_map(|bucket| window(group, bucket, fetched_at))
        })
        .collect();
    if windows.is_empty() {
        return Err(malformed());
    }
    Ok(Usage {
        windows,
        fetched_at,
        resets: None,
    })
}

fn window(group: &Group, bucket: &Bucket, fetched_at: f64) -> Option<Window> {
    // A window nothing has been spent from has not started, and its reset is
    // sent as the Unix epoch.
    let resets_at = bucket
        .reset_time
        .clone()
        .filter(|at| parse_reset_ts(Some(at)).is_some_and(|ts| ts > 0.0));
    // A zero is the value Go and protobuf leave out of JSON: a running window
    // with no figure has none left. One that has not started has no figure.
    let remaining = match bucket.remaining_fraction {
        Some(fraction) => fraction.clamp(0.0, 1.0),
        None if resets_at.is_some() => 0.0,
        None => return None,
    };
    let pct = (1.0 - remaining) * 100.0;
    let account_wide = bucket.id.starts_with("gemini-");
    let (kind, name) = match bucket.window.as_str() {
        "5h" if account_wide => (WindowKind::FiveHour, None),
        "weekly" if account_wide => (WindowKind::SevenDay, None),
        "weekly" => (WindowKind::Scoped, Some(group_name(group))),
        span => (
            WindowKind::Scoped,
            Some(format!("{} {span}", group_name(group)).trim().to_string()),
        ),
    };
    let pace = match kind {
        WindowKind::FiveHour => None,
        _ if bucket.window == "weekly" => pace_fields(pct, resets_at.as_deref(), fetched_at),
        _ => None,
    };
    Some(Window {
        kind,
        name,
        pct,
        resets_at,
        pace,
        used: None,
        limit: None,
        currency: None,
    })
}

/// "Claude and GPT models" as "Claude/GPT": the name heads a gauge.
fn group_name(group: &Group) -> String {
    let name = group.name.trim();
    let name = name
        .strip_suffix(" models")
        .or_else(|| name.strip_suffix(" Models"))
        .unwrap_or(name);
    name.replace(" and ", "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::gating::headroom;

    const NOW: f64 = 1_796_700_000.0; // 2026-12-08T05:20:00Z

    #[test]
    fn the_gemini_group_is_the_account_and_the_others_are_named() {
        let usage = parse(include_str!("fixtures/usage.json"), NOW).unwrap();
        let shape: Vec<_> = usage
            .windows
            .iter()
            .map(|w| {
                (
                    w.kind,
                    w.name.as_deref(),
                    w.pct.round(),
                    w.resets_at.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            shape,
            vec![
                (
                    WindowKind::SevenDay,
                    None,
                    25.0,
                    Some("2026-12-15T03:45:20Z")
                ),
                (
                    WindowKind::FiveHour,
                    None,
                    10.0,
                    Some("2026-12-08T08:45:20Z")
                ),
                (
                    WindowKind::Scoped,
                    Some("Claude/GPT"),
                    50.0,
                    Some("2026-12-12T03:45:20Z")
                ),
                // Untouched: the epoch reset is no reset at all.
                (WindowKind::Scoped, Some("Claude/GPT 5h"), 0.0, None),
            ]
        );
        // Claude/GPT at 50% does not gate an account nobody runs Claude on.
        assert!((headroom(&usage.windows, &[]).unwrap() - 75.0).abs() < 1e-9);
        assert!((headroom(&usage.windows, &["claude/gpt".into()]).unwrap() - 50.0).abs() < 1e-9);
    }

    #[test]
    fn a_running_window_without_a_figure_is_spent() {
        let reply = |bucket: &str| {
            format!(
                r#"{{"status":"SUCCESS","command":{{"name":"usage","data":{{"groups":[{{"name":"Gemini Models","buckets":[{bucket}]}}]}}}}}}"#
            )
        };
        let spent =
            reply(r#"{"id":"gemini-5h","window":"5h","reset_time":"2026-12-08T08:45:20Z"}"#);
        assert_eq!(parse(&spent, NOW).unwrap().windows[0].pct, 100.0);
        let idle = reply(r#"{"id":"gemini-5h","window":"5h","reset_time":"1970-01-01T00:00:00Z"}"#);
        assert!(parse(&idle, NOW).is_err(), "nothing measured");
    }

    #[test]
    fn an_answer_that_is_not_a_quota_is_an_error() {
        for text in ["", "{}", r#"{"status":"ERROR","command":{"data":{}}}"#] {
            assert!(parse(text, NOW).is_err(), "{text}");
        }
    }
}
