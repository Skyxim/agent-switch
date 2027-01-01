use chrono::{DateTime, Local, TimeZone, Timelike, Utc};
use serde::{Deserialize, Serialize};

/// Precision guaranteed by the source of a quota reset time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResetTimePrecision {
    /// The source provides (or safely derives) a reset time to the second.
    Seconds,
    /// Only the local minute is reliable; renderers must not invent seconds.
    Minutes,
}

/// Structured quota reset time stored as a UTC instant plus its source precision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaResetTime {
    /// Reset instant normalized to UTC.
    pub at: DateTime<Utc>,
    /// Precision that may be shown without fabricating detail.
    pub precision: ResetTimePrecision,
}

impl QuotaResetTime {
    /// Build a reset time from an absolute Unix timestamp in seconds.
    pub fn from_unix_seconds(seconds: i64) -> Option<Self> {
        DateTime::from_timestamp(seconds, 0).map(|at| Self {
            at,
            precision: ResetTimePrecision::Seconds,
        })
    }

    /// Derive a reset time from a relative duration using the response anchor.
    pub fn from_relative_seconds(
        anchor: DateTime<Utc>,
        seconds: i64,
        precision: ResetTimePrecision,
    ) -> Option<Self> {
        let target = anchor.timestamp().checked_add(seconds)?;
        DateTime::from_timestamp(target, 0).map(|at| Self { at, precision })
    }

    /// Parse a structured timestamp that includes an explicit UTC offset.
    ///
    /// RFC3339 timestamps are preferred. Minute-only ISO-8601 timestamps with
    /// an explicit offset are also accepted and keep minute precision.
    pub fn from_rfc3339(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return None;
        }

        let parsed = DateTime::parse_from_rfc3339(trimmed)
            .ok()
            .or_else(|| parse_minute_offset_timestamp(trimmed))?;
        let precision = timestamp_precision(trimmed)?;
        let at = parsed.with_timezone(&Utc).with_nanosecond(0)?;
        Some(Self { at, precision })
    }

    /// Format this reset instant in the supplied timezone.
    pub fn format_in_timezone<Tz>(&self, timezone: &Tz) -> String
    where
        Tz: TimeZone,
        Tz::Offset: std::fmt::Display,
    {
        let local = self.at.with_timezone(timezone);
        match self.precision {
            ResetTimePrecision::Seconds => local.format("%Y-%m-%d %H:%M:%S").to_string(),
            ResetTimePrecision::Minutes => local.format("%Y-%m-%d %H:%M").to_string(),
        }
    }

    /// Format this reset instant in the current device's local timezone.
    pub fn format_local(&self) -> String {
        self.format_in_timezone(&Local)
    }
}

fn parse_minute_offset_timestamp(value: &str) -> Option<DateTime<chrono::FixedOffset>> {
    let with_offset = match value.strip_suffix('Z').or_else(|| value.strip_suffix('z')) {
        Some(stem) => format!("{stem}+00:00"),
        None => value.to_string(),
    };
    DateTime::parse_from_str(&with_offset, "%Y-%m-%dT%H:%M%:z")
        .or_else(|_| DateTime::parse_from_str(&with_offset, "%Y-%m-%d %H:%M%:z"))
        .ok()
}

fn timestamp_precision(value: &str) -> Option<ResetTimePrecision> {
    let time_start = value.find(['T', 't', ' '])? + 1;
    let time_part = &value[time_start..];
    let time_end = time_part
        .find(['Z', 'z', '+', '-'])
        .unwrap_or(time_part.len());
    let clock = &time_part[..time_end];
    let colons = clock.bytes().filter(|&b| b == b':').count();

    match colons {
        0 => None,
        1 => Some(ResetTimePrecision::Minutes),
        _ => Some(ResetTimePrecision::Seconds),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppUsageReport {
    /// Application name, e.g. "Codex", "Antigravity"
    pub app_name: String,
    /// List of account usage reports for this application
    pub accounts: Vec<AccountUsageReport>,
}

impl AppUsageReport {
    pub fn new(app_name: impl Into<String>) -> Self {
        Self {
            app_name: app_name.into(),
            accounts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AccountUsageReport {
    /// 1-based sequential index within the application
    pub index: usize,
    /// Account alias if configured
    pub alias: Option<String>,
    /// Account email
    pub email: String,
    /// Plan or tier (e.g. "TEAM", "Google AI Pro", "FREE", etc.)
    pub tier: Option<String>,
    /// Whether this is the active account in the application
    pub is_active: bool,
    /// Error message if quota retrieval failed for this account
    pub error: Option<String>,
    /// Grouped quota windows
    pub groups: Vec<QuotaGroup>,
}

impl AccountUsageReport {
    pub fn new(index: usize, email: impl Into<String>) -> Self {
        Self {
            index,
            alias: None,
            email: email.into(),
            tier: None,
            is_active: false,
            error: None,
            groups: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QuotaGroup {
    /// Optional group name, e.g. "Gemini", "Claude & GPT", or None for ungrouped (e.g. Codex)
    pub name: Option<String>,
    /// List of quota windows in this group
    pub quotas: Vec<QuotaWindow>,
}

impl QuotaGroup {
    pub fn new(name: Option<impl Into<String>>) -> Self {
        Self {
            name: name.map(Into::into),
            quotas: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QuotaWindow {
    /// Window type, e.g. "5h", "weekly", "monthly", "daily"
    pub window_type: String,
    /// Display label for rendering, e.g. "5h", "Weekly", "5-Hour Window"
    pub display_label: String,
    /// Remaining quota percentage (0.0 ~ 100.0)
    pub remaining_percent: f64,
    /// Used quota percentage (0.0 ~ 100.0)
    pub used_percent: f64,
    /// API 返回的剩余秒数，供倒计时判断使用。
    #[serde(skip)]
    pub reset_after_seconds: Option<i64>,
    /// Legacy RFC3339 representation of the reset time.
    pub reset_time: Option<String>,
    /// Humanized relative time string, e.g. "resets in 4h 31m"
    pub resets_in_text: Option<String>,
    /// Structured reset time used for local-time rendering.
    #[serde(default)]
    pub reset_at: Option<QuotaResetTime>,
}

impl QuotaWindow {
    pub fn new(
        window_type: impl Into<String>,
        display_label: impl Into<String>,
        remaining_percent: f64,
        used_percent: f64,
        reset_time: Option<String>,
        resets_in_text: Option<String>,
    ) -> Self {
        let reset_at = reset_time.as_deref().and_then(QuotaResetTime::from_rfc3339);

        Self {
            window_type: window_type.into(),
            display_label: display_label.into(),
            remaining_percent: remaining_percent.clamp(0.0, 100.0),
            used_percent: used_percent.clamp(0.0, 100.0),
            reset_after_seconds: None,
            reset_time,
            resets_in_text,
            reset_at,
        }
    }

    /// Build a quota window with an already validated structured reset time.
    pub fn with_reset(
        window_type: impl Into<String>,
        display_label: impl Into<String>,
        remaining_percent: f64,
        used_percent: f64,
        reset_at: Option<QuotaResetTime>,
        resets_in_text: Option<String>,
    ) -> Self {
        let reset_time = reset_at.as_ref().map(|reset| reset.at.to_rfc3339());
        Self {
            window_type: window_type.into(),
            display_label: display_label.into(),
            remaining_percent: remaining_percent.clamp(0.0, 100.0),
            used_percent: used_percent.clamp(0.0, 100.0),
            reset_after_seconds: None,
            reset_time,
            resets_in_text,
            reset_at,
        }
    }

    /// Render the existing relative countdown followed by the local reset time.
    pub fn reset_display_text(&self) -> Option<String> {
        self.reset_display_text_in_timezone(&Local)
    }

    /// Render reset text in an explicit timezone (used by deterministic tests).
    pub fn reset_display_text_in_timezone<Tz>(&self, timezone: &Tz) -> Option<String>
    where
        Tz: TimeZone,
        Tz::Offset: std::fmt::Display,
    {
        let relative = self
            .resets_in_text
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty());
        let local = self
            .reset_at
            .as_ref()
            .map(|reset| reset.format_in_timezone(timezone));

        match (relative, local) {
            (Some(relative), Some(local)) => Some(format!("{relative}, {local}")),
            (Some(relative), None) => Some(relative.to_string()),
            (None, Some(local)) => Some(format!("resets at {local}")),
            (None, None) => None,
        }
    }
}

/// Convert duration in seconds to a humanized "resets in X" string.
pub fn format_resets_in_seconds(secs: i64) -> String {
    if secs <= 0 {
        return "resets soon".to_string();
    }

    let days = secs / 86400;
    let rem_s = secs % 86400;
    let hours = rem_s / 3600;
    let mins = (rem_s % 3600) / 60;

    if days > 0 {
        if hours > 0 {
            format!("resets in {}d {}h", days, hours)
        } else {
            format!("resets in {}d", days)
        }
    } else if hours > 0 {
        if mins > 0 {
            format!("resets in {}h {}m", hours, mins)
        } else {
            format!("resets in {}h", hours)
        }
    } else if mins > 0 {
        format!("resets in {}m", mins)
    } else {
        "resets soon".to_string()
    }
}

/// Convert an RFC3339 timestamp to a humanized "resets in X" relative string.
pub fn format_resets_in_rfc3339(reset_time: &str) -> Option<String> {
    format_resets_in_rfc3339_at(reset_time, Utc::now())
}

/// Convert an RFC3339 timestamp to a relative string using an explicit anchor.
pub fn format_resets_in_rfc3339_at(reset_time: &str, now: DateTime<Utc>) -> Option<String> {
    let reset = QuotaResetTime::from_rfc3339(reset_time)?;
    let secs = reset.at.timestamp().saturating_sub(now.timestamp());
    Some(format_resets_in_seconds(secs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{FixedOffset, LocalResult, NaiveDate, NaiveDateTime};

    #[derive(Clone, Debug)]
    struct TestEastern;

    impl TimeZone for TestEastern {
        type Offset = FixedOffset;

        fn from_offset(_offset: &Self::Offset) -> Self {
            Self
        }

        fn offset_from_local_date(&self, _local: &NaiveDate) -> LocalResult<Self::Offset> {
            LocalResult::None
        }

        fn offset_from_local_datetime(&self, _local: &NaiveDateTime) -> LocalResult<Self::Offset> {
            LocalResult::None
        }

        fn offset_from_utc_date(&self, utc: &NaiveDate) -> Self::Offset {
            let noon = utc.and_hms_opt(12, 0, 0).expect("valid test noon");
            self.offset_from_utc_datetime(&noon)
        }

        fn offset_from_utc_datetime(&self, utc: &NaiveDateTime) -> Self::Offset {
            let dst_start = NaiveDate::from_ymd_opt(2026, 3, 8)
                .expect("valid date")
                .and_hms_opt(7, 0, 0)
                .expect("valid time");
            let dst_end = NaiveDate::from_ymd_opt(2026, 11, 1)
                .expect("valid date")
                .and_hms_opt(6, 0, 0)
                .expect("valid time");
            if *utc >= dst_start && *utc < dst_end {
                FixedOffset::east_opt(-4 * 3600).expect("valid offset")
            } else {
                FixedOffset::east_opt(-5 * 3600).expect("valid offset")
            }
        }
    }

    fn utc_time(
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
    ) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, hour, minute, second)
            .single()
            .expect("valid test timestamp")
    }

    #[test]
    fn test_model_serialization_and_deserialization() {
        let mut report = AppUsageReport::new("Antigravity");
        let mut acc = AccountUsageReport::new(1, "test@example.com");
        acc.alias = Some("work".to_string());
        acc.tier = Some("Google AI Pro".to_string());
        acc.is_active = true;

        let mut group = QuotaGroup::new(Some("Gemini"));
        group.quotas.push(QuotaWindow::new(
            "5h",
            "5h",
            35.2,
            64.8,
            Some("2026-10-26T18:00:00Z".to_string()),
            Some("resets in 3h 30m".to_string()),
        ));
        group.quotas.push(QuotaWindow::new(
            "weekly",
            "Weekly",
            23.4,
            76.6,
            Some("2026-11-01T14:32:00Z".to_string()),
            Some("resets in 5d 23h".to_string()),
        ));
        acc.groups.push(group);
        report.accounts.push(acc);

        let json = serde_json::to_string(&report).expect("Failed to serialize AppUsageReport");
        let deserialized: AppUsageReport =
            serde_json::from_str(&json).expect("Failed to deserialize AppUsageReport");

        assert_eq!(report, deserialized);
        assert_eq!(deserialized.app_name, "Antigravity");
        assert_eq!(deserialized.accounts.len(), 1);
        assert_eq!(deserialized.accounts[0].groups.len(), 1);
        assert_eq!(deserialized.accounts[0].groups[0].quotas.len(), 2);
    }

    #[test]
    fn test_format_resets_in_seconds() {
        assert_eq!(format_resets_in_seconds(0), "resets soon");
        assert_eq!(format_resets_in_seconds(-10), "resets soon");
        assert_eq!(format_resets_in_seconds(45), "resets soon");
        assert_eq!(format_resets_in_seconds(120), "resets in 2m");
        assert_eq!(format_resets_in_seconds(3600), "resets in 1h");
        assert_eq!(format_resets_in_seconds(5400), "resets in 1h 30m");
        assert_eq!(format_resets_in_seconds(86400), "resets in 1d");
        assert_eq!(format_resets_in_seconds(97200), "resets in 1d 3h");
    }

    #[test]
    fn test_format_resets_in_rfc3339() {
        assert_eq!(format_resets_in_rfc3339(""), None);
        assert_eq!(format_resets_in_rfc3339("   "), None);
        assert_eq!(format_resets_in_rfc3339("not-a-timestamp"), None);

        let future = Utc::now() + chrono::Duration::hours(2) + chrono::Duration::minutes(15);
        let text = format_resets_in_rfc3339(&future.to_rfc3339()).unwrap();
        assert!(text.contains("resets in 2h"));

        let past = Utc::now() - chrono::Duration::minutes(10);
        let text_past = format_resets_in_rfc3339(&past.to_rfc3339()).unwrap();
        assert_eq!(text_past, "resets soon");
    }

    #[test]
    fn test_quota_reset_local_formatting_crosses_day_and_year() {
        let reset =
            QuotaResetTime::from_unix_seconds(utc_time(2026, 12, 31, 20, 30, 45).timestamp())
                .expect("valid epoch seconds");
        let plus_eight = FixedOffset::east_opt(8 * 3600).expect("valid offset");

        assert_eq!(reset.precision, ResetTimePrecision::Seconds);
        assert_eq!(reset.format_in_timezone(&plus_eight), "2027-01-01 04:30:45");

        let minute_precision = QuotaResetTime {
            at: reset.at,
            precision: ResetTimePrecision::Minutes,
        };
        assert_eq!(
            minute_precision.format_in_timezone(&plus_eight),
            "2027-01-01 04:30"
        );
    }

    #[test]
    fn test_quota_reset_dst_transitions_follow_utc_instant() {
        let before_spring =
            QuotaResetTime::from_unix_seconds(utc_time(2026, 3, 8, 6, 59, 59).timestamp())
                .expect("valid epoch seconds");
        let after_spring =
            QuotaResetTime::from_unix_seconds(utc_time(2026, 3, 8, 7, 0, 0).timestamp())
                .expect("valid epoch seconds");

        assert_eq!(
            before_spring.format_in_timezone(&TestEastern),
            "2026-03-08 01:59:59"
        );
        assert_eq!(
            after_spring.format_in_timezone(&TestEastern),
            "2026-03-08 03:00:00"
        );

        let before_fall =
            QuotaResetTime::from_unix_seconds(utc_time(2026, 11, 1, 5, 30, 0).timestamp())
                .expect("valid epoch seconds");
        let after_fall =
            QuotaResetTime::from_unix_seconds(utc_time(2026, 11, 1, 6, 30, 0).timestamp())
                .expect("valid epoch seconds");
        assert_eq!(
            before_fall.format_in_timezone(&TestEastern),
            "2026-11-01 01:30:00"
        );
        assert_eq!(
            after_fall.format_in_timezone(&TestEastern),
            "2026-11-01 01:30:00"
        );
        assert_eq!(
            before_fall
                .at
                .with_timezone(&TestEastern)
                .offset()
                .local_minus_utc(),
            -4 * 3600
        );
        assert_eq!(
            after_fall
                .at
                .with_timezone(&TestEastern)
                .offset()
                .local_minus_utc(),
            -5 * 3600
        );
    }

    #[test]
    fn test_quota_reset_parsing_preserves_source_precision() {
        let second_precision =
            QuotaResetTime::from_rfc3339("2026-01-02T03:15:42+08:00").expect("valid RFC3339");
        assert_eq!(second_precision.precision, ResetTimePrecision::Seconds);
        assert_eq!(second_precision.at, utc_time(2026, 1, 1, 19, 15, 42));

        let minute_precision =
            QuotaResetTime::from_rfc3339("2026-01-02T03:15+08:00").expect("valid minute timestamp");
        assert_eq!(minute_precision.precision, ResetTimePrecision::Minutes);
        assert_eq!(minute_precision.at, utc_time(2026, 1, 1, 19, 15, 0));

        let minute_utc =
            QuotaResetTime::from_rfc3339("2026-01-02T03:15Z").expect("valid minute UTC timestamp");
        assert_eq!(minute_utc.precision, ResetTimePrecision::Minutes);
        assert_eq!(minute_utc.at, utc_time(2026, 1, 2, 3, 15, 0));

        assert!(QuotaResetTime::from_rfc3339("").is_none());
        assert!(QuotaResetTime::from_rfc3339("2026-01-02 03:15").is_none());
        assert!(QuotaResetTime::from_rfc3339("2026-01-02T03:15:42").is_none());
        assert_eq!(QuotaResetTime::from_unix_seconds(i64::MAX), None);
    }

    #[test]
    fn test_quota_reset_relative_duration_and_overflow() {
        let anchor = utc_time(2026, 1, 2, 3, 15, 42);
        let reset =
            QuotaResetTime::from_relative_seconds(anchor, 3600, ResetTimePrecision::Minutes)
                .expect("valid relative reset");
        assert_eq!(reset.at, utc_time(2026, 1, 2, 4, 15, 42));
        assert_eq!(reset.precision, ResetTimePrecision::Minutes);

        let plus_eight = FixedOffset::east_opt(8 * 3600).expect("valid offset");
        assert_eq!(reset.format_in_timezone(&plus_eight), "2026-01-02 12:15");
        assert_eq!(
            QuotaResetTime::from_relative_seconds(anchor, i64::MAX, ResetTimePrecision::Minutes),
            None
        );
        assert_eq!(
            QuotaResetTime::from_relative_seconds(anchor, i64::MIN, ResetTimePrecision::Minutes),
            None
        );
    }

    #[test]
    fn test_reset_display_text_keeps_relative_and_appends_local_time() {
        let reset =
            QuotaResetTime::from_rfc3339("2026-01-02T03:15:42+08:00").expect("valid RFC3339");
        let plus_eight = FixedOffset::east_opt(8 * 3600).expect("valid offset");
        let window = QuotaWindow::with_reset(
            "5h",
            "5h",
            75.0,
            25.0,
            Some(reset.clone()),
            Some("resets in 4h 31m".to_string()),
        );

        assert_eq!(
            window
                .reset_display_text_in_timezone(&plus_eight)
                .as_deref(),
            Some("resets in 4h 31m, 2026-01-02 03:15:42")
        );

        let minute_window = QuotaWindow::new(
            "5h",
            "5h",
            75.0,
            25.0,
            Some("2026-01-02T03:15+08:00".to_string()),
            Some("resets in 4h 31m".to_string()),
        );
        assert_eq!(
            minute_window
                .reset_display_text_in_timezone(&plus_eight)
                .as_deref(),
            Some("resets in 4h 31m, 2026-01-02 03:15")
        );

        let invalid_window = QuotaWindow::new(
            "5h",
            "5h",
            75.0,
            25.0,
            Some("invalid reset".to_string()),
            Some("resets soon".to_string()),
        );
        assert_eq!(
            invalid_window
                .reset_display_text_in_timezone(&plus_eight)
                .as_deref(),
            Some("resets soon")
        );

        let relative_only = QuotaWindow::new(
            "5h",
            "5h",
            75.0,
            25.0,
            None,
            Some("resets in 2h".to_string()),
        );
        assert_eq!(
            relative_only
                .reset_display_text_in_timezone(&plus_eight)
                .as_deref(),
            Some("resets in 2h")
        );

        let absolute_only =
            QuotaWindow::with_reset("5h", "5h", 75.0, 25.0, Some(reset.clone()), None);
        assert_eq!(
            absolute_only
                .reset_display_text_in_timezone(&plus_eight)
                .as_deref(),
            Some("resets at 2026-01-02 03:15:42")
        );

        let empty = QuotaWindow::new("5h", "5h", 75.0, 25.0, None, None);
        assert_eq!(empty.reset_display_text_in_timezone(&plus_eight), None);
    }

    #[test]
    fn test_format_resets_in_rfc3339_uses_anchor_and_handles_expiry() {
        let anchor = utc_time(2026, 1, 2, 3, 0, 0);
        assert_eq!(
            format_resets_in_rfc3339_at("2026-01-02T05:15:00Z", anchor).as_deref(),
            Some("resets in 2h 15m")
        );
        assert_eq!(
            format_resets_in_rfc3339_at("2026-01-02T02:50:00Z", anchor).as_deref(),
            Some("resets soon")
        );
        assert_eq!(format_resets_in_rfc3339_at("invalid", anchor), None);
    }
}
