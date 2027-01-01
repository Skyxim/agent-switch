use base64::prelude::*;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};

fn deserialize_optional_i64<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value.and_then(|value| value.as_i64()))
}

// ---------------------------------------------------------------------------
// Codex DTOs
// ---------------------------------------------------------------------------

/// Codex ChatGPT workspace/account claims under `https://api.openai.com/auth`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CodexAuthClaims {
    #[serde(default)]
    pub chatgpt_account_id: Option<String>,
    #[serde(default)]
    pub chatgpt_user_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub chatgpt_plan_type: Option<String>,
}

/// Codex profile claims under `https://api.openai.com/profile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CodexProfileClaims {
    #[serde(default)]
    pub email: Option<String>,
}

/// Strongly-typed JWT Claims for Codex id_token / access_token payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CodexJwtClaims {
    #[serde(default)]
    pub sub: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub iss: Option<String>,
    #[serde(default)]
    pub exp: Option<i64>,
    #[serde(default)]
    pub iat: Option<i64>,
    #[serde(default, rename = "https://api.openai.com/auth")]
    pub auth: Option<CodexAuthClaims>,
    #[serde(default, rename = "https://api.openai.com/profile")]
    pub profile: Option<CodexProfileClaims>,
}

impl CodexJwtClaims {
    /// Attempt to parse JWT claims from an encoded JWT string.
    pub fn from_jwt(jwt: &str) -> Option<Self> {
        let parts: Vec<&str> = jwt.split('.').collect();
        if parts.len() < 2 {
            return None;
        }
        let unpadded = parts[1].trim_end_matches('=');
        let decoded = BASE64_URL_SAFE_NO_PAD.decode(unpadded).ok()?;
        serde_json::from_slice(&decoded).ok()
    }
}

/// Strongly-typed response from Codex usage endpoint (`https://chatgpt.com/backend-api/wham/usage`).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct CodexUsageResponse {
    #[serde(default)]
    pub plan_type: Option<String>,
    #[serde(default)]
    pub rate_limit: Option<CodexRateLimit>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct CodexRateLimit {
    #[serde(default)]
    pub primary_window: Option<CodexQuotaWindowDto>,
    #[serde(default)]
    pub secondary_window: Option<CodexQuotaWindowDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct CodexQuotaWindowDto {
    #[serde(default)]
    pub used_percent: Option<f64>,
    #[serde(default)]
    pub limit_window_seconds: Option<i64>,
    #[serde(default)]
    pub window_seconds: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_optional_i64")]
    pub reset_after_seconds: Option<i64>,
    /// Absolute reset time as Unix epoch seconds, when provided by the API.
    #[serde(default, deserialize_with = "deserialize_optional_i64")]
    pub reset_at: Option<i64>,
}

pub(super) const FIVE_HOUR_SECONDS: i64 = 18_000;

impl CodexQuotaWindowDto {
    /// Whether this window has valid rate limit or usage information.
    pub fn is_valid(&self) -> bool {
        self.used_percent.is_some()
            || self.reset_after_seconds.is_some()
            || self.reset_at.is_some()
            || self.limit_window_seconds.is_some()
            || self.window_seconds.is_some()
    }

    /// Effective window duration in seconds.
    pub fn effective_window_seconds(&self) -> Option<i64> {
        self.limit_window_seconds.or(self.window_seconds)
    }

    /// Convert into domain `QuotaWindow`.
    pub fn to_quota_window(&self) -> Option<crate::model::QuotaWindow> {
        self.to_quota_window_at(Utc::now())
    }

    /// Convert into domain `QuotaWindow` using the response anchor for relative resets.
    pub fn to_quota_window_at(
        &self,
        observed_at: DateTime<Utc>,
    ) -> Option<crate::model::QuotaWindow> {
        let used_pct = self.used_percent.unwrap_or(0.0).clamp(0.0, 100.0);
        let rem_pct = (100.0 - used_pct).clamp(0.0, 100.0);

        let secs_opt = self.effective_window_seconds();
        let (window_type, display_label) = match secs_opt {
            Some(FIVE_HOUR_SECONDS) => ("5h".to_string(), "5h".to_string()),
            Some(604800) => ("weekly".to_string(), "Weekly".to_string()),
            Some(86400) => ("daily".to_string(), "Daily".to_string()),
            Some(2592000) => ("monthly".to_string(), "Monthly".to_string()),
            Some(s) if s > 0 && s % 86400 == 0 => {
                let d = s / 86400;
                (format!("{}d", d), format!("{}-Day", d))
            }
            Some(s) if s > 0 && s % 3600 == 0 => {
                let h = s / 3600;
                (format!("{}h", h), format!("{}-Hour", h))
            }
            Some(s) if s > 0 => (format!("{}s", s), format!("{}-Sec", s)),
            _ => ("window".to_string(), "Window".to_string()),
        };

        let absolute_reset = self
            .reset_at
            .and_then(crate::model::QuotaResetTime::from_unix_seconds);
        let relative_reset = self
            .reset_after_seconds
            .filter(|&secs| secs > 0)
            .and_then(|secs| {
                crate::model::QuotaResetTime::from_relative_seconds(
                    observed_at,
                    secs,
                    crate::model::ResetTimePrecision::Minutes,
                )
            });
        // Keep the existing relative countdown untouched, as long as its
        // duration can be represented safely.
        let relative_text = self.reset_after_seconds.and_then(|secs| {
            if secs <= 0 {
                Some("resets soon".to_string())
            } else {
                relative_reset
                    .as_ref()
                    .map(|_| crate::model::format_resets_in_seconds(secs))
            }
        });

        // Prefer the API's absolute timestamp for the local reset time. Only
        // derive an instant from the relative duration when no valid absolute
        // timestamp is available, and never expose an already-expired instant.
        let (reset, absolute_expired) = match absolute_reset {
            Some(reset) if reset.at > observed_at => (Some(reset), false),
            Some(_) => (None, true),
            None => (relative_reset, false),
        };
        // If an expired absolute timestamp is the only time information, report
        // it as soon instead of displaying a past date/time.
        let resets_in_text = relative_text.or_else(|| {
            if absolute_expired && reset.is_none() {
                Some("resets soon".to_string())
            } else {
                None
            }
        });

        let reset_after_s = self.reset_after_seconds.or_else(|| {
            reset
                .as_ref()
                .map(|time| (time.at - observed_at).num_seconds())
        });
        let mut window = crate::model::QuotaWindow::with_reset(
            window_type,
            display_label,
            rem_pct,
            used_pct,
            reset,
            resets_in_text,
        );
        window.reset_after_seconds = reset_after_s;
        Some(window)
    }
}

impl CodexUsageResponse {
    /// Iterate over the same valid windows used for quota display.
    fn valid_windows(&self) -> impl Iterator<Item = &CodexQuotaWindowDto> {
        self.rate_limit
            .iter()
            .flat_map(|rate| [rate.primary_window.as_ref(), rate.secondary_window.as_ref()])
            .flatten()
            .filter(|window| window.is_valid())
    }

    /// Parse and sort quota windows from the response.
    pub fn parse_quota_windows(&self) -> Vec<crate::model::QuotaWindow> {
        self.parse_quota_windows_at(Utc::now())
    }

    /// Parse and sort quota windows using a single response-time anchor.
    pub fn parse_quota_windows_at(
        &self,
        observed_at: DateTime<Utc>,
    ) -> Vec<crate::model::QuotaWindow> {
        let mut quotas: Vec<_> = self
            .valid_windows()
            .filter_map(|window| window.to_quota_window_at(observed_at))
            .collect();

        quotas.sort_by_key(|q| match q.window_type.as_str() {
            "5h" => 0,
            "daily" => 1,
            "weekly" => 2,
            "monthly" => 3,
            _ => 4,
        });

        quotas
    }
}

// ---------------------------------------------------------------------------
// Antigravity (AGY) DTOs
// ---------------------------------------------------------------------------

/// Fallback / legacy `oauth_creds.json` format used by Gemini / Antigravity CLI.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct GeminiOAuthCredentialsFile {
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub id_token: Option<String>,
    #[serde(default)]
    pub id_token_email: Option<String>,
    #[serde(default)]
    pub expiry_date: Option<i64>,
    #[serde(default)]
    pub token_type: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{FixedOffset, TimeZone};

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
    fn test_codex_jwt_claims_parsing() {
        let payload_json = r#"{"sub":"user_12345","email":"dev@openai.com","plan":"team"}"#;
        let header = BASE64_URL_SAFE_NO_PAD.encode(b"{\"alg\":\"none\"}");
        let payload = BASE64_URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        let token = format!("{}.{}.sig", header, payload);

        let claims = CodexJwtClaims::from_jwt(&token).expect("Failed to parse claims");
        assert_eq!(claims.sub.as_deref(), Some("user_12345"));
        assert_eq!(claims.email.as_deref(), Some("dev@openai.com"));
        assert_eq!(claims.plan.as_deref(), Some("team"));
    }

    #[test]
    fn test_codex_usage_response_deserialization() {
        let json_data = r#"{
            "plan_type": "plus",
            "rate_limit": {
                "primary_window": {
                    "used_percent": 25.5,
                    "limit_window_seconds": 18000,
                    "reset_after_seconds": 3600
                },
                "secondary_window": {
                    "used_percent": 50.0,
                    "window_seconds": 604800,
                    "reset_after_seconds": 86400
                }
            }
        }"#;

        let resp: CodexUsageResponse = serde_json::from_str(json_data).unwrap();
        assert_eq!(resp.plan_type.as_deref(), Some("plus"));

        let anchor = utc_time(2026, 1, 2, 3, 0, 0);
        let windows = resp.parse_quota_windows_at(anchor);
        assert_eq!(windows.len(), 2);
        assert_eq!(windows[0].window_type, "5h");
        assert_eq!(windows[0].display_label, "5h");
        assert_eq!(windows[0].used_percent, 25.5);
        assert_eq!(windows[0].remaining_percent, 74.5);
        assert_eq!(windows[0].resets_in_text.as_deref(), Some("resets in 1h"));
        assert_eq!(
            windows[0].reset_at.as_ref().map(|reset| reset.at),
            Some(utc_time(2026, 1, 2, 4, 0, 0))
        );
        assert_eq!(
            windows[0].reset_at.as_ref().map(|reset| reset.precision),
            Some(crate::model::ResetTimePrecision::Minutes)
        );
        assert_eq!(windows[1].window_type, "weekly");
        assert_eq!(windows[1].display_label, "Weekly");
    }

    #[test]
    fn test_codex_absolute_reset_at_wins_without_rewriting_relative_countdown() {
        let anchor = utc_time(2026, 1, 2, 3, 0, 0);
        let absolute = utc_time(2026, 1, 2, 5, 15, 42);
        let dto = CodexQuotaWindowDto {
            used_percent: Some(25.0),
            limit_window_seconds: Some(18_000),
            window_seconds: None,
            reset_after_seconds: Some(60),
            reset_at: Some(absolute.timestamp()),
        };

        let window = dto.to_quota_window_at(anchor).expect("quota window");
        assert_eq!(window.resets_in_text.as_deref(), Some("resets in 1m"));
        let reset = window.reset_at.as_ref().expect("structured reset time");
        assert_eq!(reset.at, absolute);
        assert_eq!(reset.precision, crate::model::ResetTimePrecision::Seconds);

        let plus_eight = FixedOffset::east_opt(8 * 3600).expect("valid offset");
        assert_eq!(
            window
                .reset_display_text_in_timezone(&plus_eight)
                .as_deref(),
            Some("resets in 1m, 2026-01-02 13:15:42")
        );
    }

    #[test]
    fn test_codex_invalid_absolute_reset_falls_back_to_relative() {
        let anchor = utc_time(2026, 1, 2, 3, 0, 0);
        let json_data = r#"{
            "rate_limit": {
                "primary_window": {
                    "used_percent": 20.0,
                    "limit_window_seconds": 18000,
                    "reset_after_seconds": 3600,
                    "reset_at": "not-a-timestamp"
                }
            }
        }"#;

        let resp: CodexUsageResponse = serde_json::from_str(json_data).unwrap();
        let window = resp.parse_quota_windows_at(anchor).remove(0);
        assert_eq!(window.resets_in_text.as_deref(), Some("resets in 1h"));
        let reset = window.reset_at.as_ref().expect("relative reset time");
        assert_eq!(reset.at, utc_time(2026, 1, 2, 4, 0, 0));
        assert_eq!(reset.precision, crate::model::ResetTimePrecision::Minutes);

        let float_json = r#"{
            "rate_limit": {
                "primary_window": {
                    "used_percent": 20.0,
                    "limit_window_seconds": 18000,
                    "reset_after_seconds": 3600,
                    "reset_at": 1767320000.5
                }
            }
        }"#;
        let float_resp: CodexUsageResponse = serde_json::from_str(float_json).unwrap();
        assert_eq!(
            float_resp
                .rate_limit
                .as_ref()
                .and_then(|limit| limit.primary_window.as_ref())
                .and_then(|window| window.reset_at),
            None
        );

        let overflow = CodexQuotaWindowDto {
            used_percent: Some(20.0),
            limit_window_seconds: Some(18_000),
            window_seconds: None,
            reset_after_seconds: Some(3600),
            reset_at: Some(i64::MAX),
        };
        let overflow_window = overflow.to_quota_window_at(anchor).expect("quota window");
        assert_eq!(
            overflow_window
                .reset_at
                .as_ref()
                .map(|reset| reset.precision),
            Some(crate::model::ResetTimePrecision::Minutes)
        );
    }

    #[test]
    fn test_codex_expired_absolute_reset_is_not_reported_as_future() {
        let anchor = utc_time(2026, 1, 2, 3, 0, 0);
        let expired = utc_time(2026, 1, 2, 2, 59, 55);
        let dto = CodexQuotaWindowDto {
            used_percent: Some(20.0),
            limit_window_seconds: Some(18_000),
            window_seconds: None,
            reset_after_seconds: Some(3600),
            reset_at: Some(expired.timestamp()),
        };

        let window = dto.to_quota_window_at(anchor).expect("quota window");
        assert_eq!(window.resets_in_text.as_deref(), Some("resets in 1h"));
        assert_eq!(window.reset_at, None);
        assert_eq!(
            window.reset_display_text_in_timezone(&FixedOffset::east_opt(0).unwrap()),
            Some("resets in 1h".to_string())
        );

        let at_boundary = CodexQuotaWindowDto {
            reset_at: Some(anchor.timestamp()),
            ..dto
        };
        let boundary_window = at_boundary
            .to_quota_window_at(anchor)
            .expect("quota window");
        assert_eq!(
            boundary_window.resets_in_text.as_deref(),
            Some("resets in 1h")
        );
        assert_eq!(boundary_window.reset_at, None);

        let expired_without_relative = CodexQuotaWindowDto {
            reset_after_seconds: None,
            ..at_boundary
        };
        let expired_only = expired_without_relative
            .to_quota_window_at(anchor)
            .expect("quota window");
        assert_eq!(expired_only.resets_in_text.as_deref(), Some("resets soon"));
        assert_eq!(expired_only.reset_at, None);
    }

    #[test]
    fn test_codex_missing_and_invalid_reset_times_do_not_fabricate_time() {
        let anchor = utc_time(2026, 1, 2, 3, 0, 0);
        let empty = CodexQuotaWindowDto {
            used_percent: Some(20.0),
            limit_window_seconds: Some(18_000),
            window_seconds: None,
            reset_after_seconds: None,
            reset_at: None,
        };
        let empty_window = empty.to_quota_window_at(anchor).expect("quota window");
        assert_eq!(empty_window.resets_in_text, None);
        assert_eq!(empty_window.reset_at, None);

        for seconds in [0, -10] {
            let dto = CodexQuotaWindowDto {
                used_percent: Some(20.0),
                limit_window_seconds: Some(18_000),
                window_seconds: None,
                reset_after_seconds: Some(seconds),
                reset_at: None,
            };
            let window = dto.to_quota_window_at(anchor).expect("quota window");
            assert_eq!(window.resets_in_text.as_deref(), Some("resets soon"));
            assert_eq!(window.reset_at, None);
        }

        let overflow = CodexQuotaWindowDto {
            used_percent: Some(20.0),
            limit_window_seconds: Some(18_000),
            window_seconds: None,
            reset_after_seconds: Some(i64::MAX),
            reset_at: Some(i64::MAX),
        };
        let overflow_window = overflow.to_quota_window_at(anchor).expect("quota window");
        assert_eq!(overflow_window.resets_in_text, None);
        assert_eq!(overflow_window.reset_at, None);

        let invalid_relative_json = r#"{
            "rate_limit": {
                "primary_window": {
                    "used_percent": 20.0,
                    "limit_window_seconds": 18000,
                    "reset_after_seconds": "oops"
                }
            }
        }"#;
        let resp: CodexUsageResponse =
            serde_json::from_str(invalid_relative_json).expect("tolerant time deserialization");
        let window = resp.parse_quota_windows_at(anchor).remove(0);
        assert_eq!(window.resets_in_text, None);
        assert_eq!(window.reset_at, None);
    }
}
