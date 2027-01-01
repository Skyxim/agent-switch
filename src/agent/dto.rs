use base64::prelude::*;
use chrono::Utc;
use serde::{Deserialize, Serialize};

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
    #[serde(default)]
    pub reset_after_seconds: Option<i64>,
}

pub(super) const FIVE_HOUR_SECONDS: i64 = 18_000;

impl CodexQuotaWindowDto {
    /// Whether this window has valid rate limit or usage information.
    pub fn is_valid(&self) -> bool {
        self.used_percent.is_some()
            || self.reset_after_seconds.is_some()
            || self.limit_window_seconds.is_some()
            || self.window_seconds.is_some()
    }

    /// Effective window duration in seconds.
    pub fn effective_window_seconds(&self) -> Option<i64> {
        self.limit_window_seconds.or(self.window_seconds)
    }

    /// Convert into domain `QuotaWindow`.
    pub fn to_quota_window(&self) -> Option<crate::model::QuotaWindow> {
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

        let reset_after_s = self.reset_after_seconds;
        let resets_in_text = reset_after_s.map(crate::model::format_resets_in_seconds);
        let reset_time =
            reset_after_s.map(|s| (Utc::now() + chrono::Duration::seconds(s)).to_rfc3339());

        let mut window = crate::model::QuotaWindow::new(
            window_type,
            display_label,
            rem_pct,
            used_pct,
            reset_time,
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
        let mut quotas: Vec<_> = self
            .valid_windows()
            .filter_map(CodexQuotaWindowDto::to_quota_window)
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

        let windows = resp.parse_quota_windows();
        assert_eq!(windows.len(), 2);
        assert_eq!(windows[0].window_type, "5h");
        assert_eq!(windows[0].display_label, "5h");
        assert_eq!(windows[0].used_percent, 25.5);
        assert_eq!(windows[0].remaining_percent, 74.5);
        assert_eq!(windows[1].window_type, "weekly");
        assert_eq!(windows[1].display_label, "Weekly");
    }
}
