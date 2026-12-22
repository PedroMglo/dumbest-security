//! Explicit-time evaluation of recorded validity, not live credential status.
//! No ambient clock, revocation lookup, network verification or rotation.
use chrono::{DateTime, FixedOffset, TimeDelta};
use ds_domain::graph::{timestamp, GraphError, Node};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowState {
    Unknown,
    NotYetWithinRecordedWindow,
    RecordedEndPassed,
    RecordedEndApproaching,
    WithinRecordedWindow,
    PartialWindow,
}

pub fn evaluate(
    version: &Node,
    at: &DateTime<FixedOffset>,
    warning_days: u32,
) -> Result<WindowState, GraphError> {
    if warning_days > 3650 {
        return Err(GraphError::Limit);
    }
    let Node::Version {
        valid_from,
        valid_to,
        ..
    } = version
    else {
        return Err(GraphError::InvalidEndpoint);
    };
    let start = valid_from.as_deref().map(timestamp).transpose()?;
    let end = valid_to.as_deref().map(timestamp).transpose()?;
    if start
        .as_ref()
        .zip(end.as_ref())
        .is_some_and(|(a, b)| a >= b)
    {
        return Err(GraphError::InvalidTime);
    }
    if start.as_ref().is_some_and(|s| at < s) {
        return Ok(WindowState::NotYetWithinRecordedWindow);
    }
    if let Some(e) = end.as_ref() {
        if at >= e {
            return Ok(WindowState::RecordedEndPassed);
        }
        if e.signed_duration_since(*at) <= TimeDelta::days(i64::from(warning_days)) {
            return Ok(WindowState::RecordedEndApproaching);
        }
    }
    Ok(match (start, end) {
        (None, None) => WindowState::Unknown,
        (Some(_), Some(_)) => WindowState::WithinRecordedWindow,
        _ => WindowState::PartialWindow,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn version(start: Option<&str>, end: Option<&str>) -> Node {
        Node::Version {
            id: "v.synthetic".into(),
            asset_id: "asset.synthetic".into(),
            ordinal: 1,
            valid_from: start.map(str::to_owned),
            valid_to: end.map(str::to_owned),
        }
    }
    #[test]
    fn half_open_boundary_and_warning_window() {
        let v = version(Some("2026-01-01T00:00:00Z"), Some("2026-01-10T00:00:00Z"));
        assert_eq!(
            evaluate(&v, &timestamp("2025-12-31T23:59:59Z").unwrap(), 30).unwrap(),
            WindowState::NotYetWithinRecordedWindow
        );
        assert_eq!(
            evaluate(&v, &timestamp("2026-01-09T00:00:00Z").unwrap(), 1).unwrap(),
            WindowState::RecordedEndApproaching
        );
        assert_eq!(
            evaluate(&v, &timestamp("2026-01-10T00:00:00Z").unwrap(), 1).unwrap(),
            WindowState::RecordedEndPassed
        );
    }
    #[test]
    fn unknown_and_partial_windows_never_establish_active_status() {
        let at = timestamp("2026-01-01T00:00:00Z").unwrap();
        assert_eq!(
            evaluate(&version(None, None), &at, 30).unwrap(),
            WindowState::Unknown
        );
        assert_eq!(
            evaluate(&version(Some("2025-01-01T00:00:00Z"), None), &at, 30).unwrap(),
            WindowState::PartialWindow
        );
    }
}
