use crate::agent::dto::{CodexJwtClaims, GeminiOAuthCredentialsFile};
use crate::agent::traits::{
    AccountDisplayItem, AccountIdentity, AccountListModel, AgentApp, BoxFuture, CurrentAccountInfo,
    UsageReport,
};
use crate::crypto::CryptoProvider;
use crate::model::{format_resets_in_rfc3339_at, QuotaGroup, QuotaResetTime, QuotaWindow};
use crate::util::{atomic_write, decode_jwt_payload};
use crate::vault::{Account, Store};
use anyhow::{bail, Context, Result};
use base64::prelude::*;
use chrono::{DateTime, Utc};
use colored::*;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

pub const AGY_SERVICE: &str = "gemini";
pub const AGY_USER: &str = "antigravity";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgyCreds {
    #[serde(default)]
    pub token: AgyToken,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_email: Option<String>,
}

pub type AgyCredentials = AgyCreds;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgyToken {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry_date: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<i64>,
}

/// Resolves the Antigravity base directory:
/// 1. `ANTIGRAVITY_HOME` (if non-empty)
/// 2. `AGY_HOME` (if non-empty)
/// 3. `$HOME/.gemini/antigravity-cli` (via `dirs::home_dir()` or `HOME`)
///
/// Fallback: `.gemini/antigravity-cli`
pub fn default_dir() -> PathBuf {
    if let Ok(val) = env::var("ANTIGRAVITY_HOME") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(val) = env::var("AGY_HOME") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let home = dirs::home_dir().or_else(|| {
        env::var("HOME").ok().and_then(|h| {
            let trimmed = h.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(PathBuf::from(trimmed))
            }
        })
    });
    if let Some(user_home) = home {
        return user_home.join(".gemini").join("antigravity-cli");
    }
    PathBuf::from(".gemini").join("antigravity-cli")
}

/// Resolves the default path to `antigravity-oauth-token`:
/// 1. `ANTIGRAVITY_HOME/antigravity-oauth-token` or `AGY_HOME/antigravity-oauth-token`
/// 2. `$HOME/.gemini/antigravity-cli/antigravity-oauth-token`
pub fn default_token_path() -> PathBuf {
    default_dir().join("antigravity-oauth-token")
}

/// Resolves the default path to legacy/fallback credentials (`oauth_creds.json`):
/// 1. `ANTIGRAVITY_HOME/oauth_creds.json` or `AGY_HOME/oauth_creds.json`
/// 2. `$HOME/.gemini/oauth_creds.json`
pub fn default_creds_path() -> PathBuf {
    if let Ok(val) = env::var("ANTIGRAVITY_HOME") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("oauth_creds.json");
        }
    }
    if let Ok(val) = env::var("AGY_HOME") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("oauth_creds.json");
        }
    }
    let home = dirs::home_dir().or_else(|| {
        env::var("HOME").ok().and_then(|h| {
            let trimmed = h.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(PathBuf::from(trimmed))
            }
        })
    });
    if let Some(user_home) = home {
        return user_home.join(".gemini").join("oauth_creds.json");
    }
    PathBuf::from(".gemini").join("oauth_creds.json")
}

#[derive(Default)]
pub struct AgyAgent;

/// Parse the tab-separated quota report printed by `agy -p /usage`.
///
/// Recognized rows use the layout
/// `group<TAB>bucket<TAB>remaining-percent<TAB>RFC3339-reset-time`.
/// Any malformed, duplicated, or unknown row returns `None` so callers fall
/// back to the original text instead of showing partial or misaligned data.
pub fn parse_quota_groups(text: &str) -> Option<Vec<QuotaGroup>> {
    parse_quota_groups_at(text, Utc::now())
}

fn parse_quota_groups_at(text: &str, observed_at: DateTime<Utc>) -> Option<Vec<QuotaGroup>> {
    let mut grouped: Vec<(String, Vec<QuotaWindow>)> = Vec::new();

    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').map(str::trim).collect();
        if fields.len() != 4 || fields.iter().any(|field| field.is_empty()) {
            return None;
        }

        let group = fields[0];
        let (window_type, display_label) = match fields[1] {
            "Five Hour Limit Remaining" => ("5h", "5h"),
            "Weekly Limit Remaining" => ("weekly", "Weekly"),
            _ => return None,
        };

        let remaining_percent: f64 = fields[2].strip_suffix('%')?.trim().parse().ok()?;
        if !remaining_percent.is_finite() || !(0.0..=100.0).contains(&remaining_percent) {
            return None;
        }

        let reset_raw = fields[3];
        let reset = QuotaResetTime::from_rfc3339(reset_raw)?;
        let (reset_at, resets_in_text) = if reset.at > observed_at {
            (
                Some(reset),
                Some(format_resets_in_rfc3339_at(reset_raw, observed_at)?),
            )
        } else {
            (None, Some("resets soon".to_string()))
        };
        let used_percent = (100.0 - remaining_percent).clamp(0.0, 100.0);
        let quota = QuotaWindow::with_reset(
            window_type,
            display_label,
            remaining_percent,
            used_percent,
            reset_at,
            resets_in_text,
        );

        if let Some((_, quotas)) = grouped.iter_mut().find(|(name, _)| name == group) {
            if quotas
                .iter()
                .any(|existing| existing.window_type == quota.window_type)
            {
                return None;
            }
            quotas.push(quota);
        } else {
            grouped.push((group.to_string(), vec![quota]));
        }
    }

    if grouped.is_empty() {
        return None;
    }

    grouped.sort_by_key(|(name, _)| match name.as_str() {
        "Gemini Models" => 0,
        _ => 1,
    });

    let mut groups = Vec::with_capacity(grouped.len());
    for (name, mut quotas) in grouped {
        quotas.sort_by_key(|quota| match quota.window_type.as_str() {
            "5h" => 0,
            "daily" => 1,
            "weekly" => 2,
            "monthly" => 3,
            _ => 4,
        });
        groups.push(QuotaGroup {
            name: Some(name),
            quotas,
        });
    }

    Some(groups)
}

impl AgyAgent {
    pub fn new() -> Self {
        Self
    }

    pub fn default_dir() -> PathBuf {
        default_dir()
    }

    pub fn default_token_path() -> PathBuf {
        default_token_path()
    }

    pub fn default_creds_path() -> PathBuf {
        default_creds_path()
    }

    /// Read raw credentials from Keyring, environment variable, or fallback files
    pub fn read_credentials_raw() -> Result<Vec<u8>> {
        // 1. Check environment variable AGY_KEYRING_DATA
        if let Ok(val) = env::var("AGY_KEYRING_DATA") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                if let Ok(decoded) = BASE64_STANDARD.decode(trimmed) {
                    return Ok(decoded);
                } else {
                    return Ok(trimmed.as_bytes().to_vec());
                }
            }
        }

        // 2. Try OS Keyring
        if let Ok(data) = Self::read_keyring() {
            if !data.is_empty() {
                return Ok(data);
            }
        }

        // 3. Prefer antigravity-oauth-token
        let agy_token_path = Self::default_token_path();
        if agy_token_path.exists() {
            if let Ok(content) = fs::read(&agy_token_path) {
                let trimmed = content.trim_ascii();
                if !trimmed.is_empty() {
                    return Ok(content);
                }
            }
        }

        // 4. Fallback to oauth_creds.json
        let oauth_path = Self::default_creds_path();
        if oauth_path.exists() {
            if let Ok(content) = fs::read(&oauth_path) {
                let trimmed = content.trim_ascii();
                if !trimmed.is_empty() {
                    if let Ok(converted) = Self::convert_gemini_oauth_json(&content) {
                        return Ok(converted);
                    }
                    return Ok(content);
                }
            }
        }

        bail!(
            "Could not find Antigravity credentials in Keyring, AGY_KEYRING_DATA, {}, or {}",
            agy_token_path.display(),
            oauth_path.display()
        )
    }

    /// Attempt to read from system keyring (Linux secret-tool, macOS security)
    fn read_keyring() -> Result<Vec<u8>> {
        #[cfg(target_os = "linux")]
        {
            // Try secret-tool lookup service gemini username antigravity
            let output = Command::new("secret-tool")
                .args(["lookup", "service", AGY_SERVICE, "username", AGY_USER])
                .output();

            if let Ok(out) = output {
                if out.status.success() && !out.stdout.is_empty() {
                    return Self::decode_keyring_value(&out.stdout);
                }
            }

            // Also try lookup service gemini:antigravity
            let output2 = Command::new("secret-tool")
                .args([
                    "lookup",
                    "service",
                    &format!("{}:{}", AGY_SERVICE, AGY_USER),
                ])
                .output();

            if let Ok(out) = output2 {
                if out.status.success() && !out.stdout.is_empty() {
                    return Self::decode_keyring_value(&out.stdout);
                }
            }
        }

        #[cfg(target_os = "macos")]
        {
            let output = Command::new("/usr/bin/security")
                .args([
                    "find-generic-password",
                    "-s",
                    AGY_SERVICE,
                    "-a",
                    AGY_USER,
                    "-w",
                ])
                .output();

            if let Ok(out) = output {
                if out.status.success() && !out.stdout.is_empty() {
                    return Self::decode_keyring_value(&out.stdout);
                }
            }
        }

        bail!("Keyring lookup returned no result")
    }

    /// Write credentials to system Keyring and fallback files
    pub fn write_credentials(data: &[u8]) -> Result<()> {
        Self::write_credentials_raw(data)
    }

    /// Write credentials to system Keyring, antigravity-oauth-token, and oauth_creds.json
    pub fn write_credentials_raw(data: &[u8]) -> Result<()> {
        let mut keyring_written = false;

        #[cfg(target_os = "linux")]
        {
            let label = format!("Password for '{}' on '{}'", AGY_USER, AGY_SERVICE);
            let child = Command::new("secret-tool")
                .args([
                    "store",
                    &format!("--label={}", label),
                    "service",
                    AGY_SERVICE,
                    "username",
                    AGY_USER,
                ])
                .stdin(std::process::Stdio::piped())
                .spawn();

            if let Ok(mut c) = child {
                use std::io::Write;
                if let Some(ref mut stdin) = c.stdin {
                    let _ = stdin.write_all(data);
                }
                if let Ok(status) = c.wait() {
                    if status.success() {
                        keyring_written = true;
                    }
                }
            }
        }

        #[cfg(target_os = "macos")]
        {
            let b64 = BASE64_STANDARD.encode(data);
            let line = format!("go-keyring-base64:{}", b64);
            let status = Command::new("/usr/bin/security")
                .args([
                    "add-generic-password",
                    "-U",
                    "-s",
                    AGY_SERVICE,
                    "-a",
                    AGY_USER,
                    "-w",
                    &line,
                ])
                .status();
            if let Ok(s) = status {
                if s.success() {
                    keyring_written = true;
                }
            }
        }

        let _ = keyring_written;

        let parsed_creds = serde_json::from_slice::<AgyCreds>(data).ok();

        // 1. Write antigravity-oauth-token
        let token_path = Self::default_token_path();
        if let Some(mut creds) = parsed_creds.clone() {
            if creds.auth_method.is_none() {
                creds.auth_method = Some("consumer".to_string());
            }
            if creds.id_token_email.is_none() {
                if let Some(ref it) = creds.id_token {
                    if let Some(payload) = decode_jwt_payload(it) {
                        if let Some(e) = payload.get("email").and_then(|v| v.as_str()) {
                            creds.id_token_email = Some(e.to_string());
                        }
                    }
                }
            }
            if creds.token.token_type.is_none() {
                creds.token.token_type = Some("Bearer".to_string());
            }
            if creds.token.expiry.is_none() && creds.token.expiry_date.is_some() {
                if let Some(exp_date) = creds.token.expiry_date {
                    let dt_opt = if exp_date > 100_000_000_000 {
                        chrono::DateTime::from_timestamp_millis(exp_date)
                    } else {
                        chrono::DateTime::from_timestamp(exp_date, 0)
                    };
                    if let Some(dt) = dt_opt {
                        creds.token.expiry = Some(dt.to_rfc3339());
                    }
                }
            } else if creds.token.expiry_date.is_none() && creds.token.expiry.is_some() {
                if let Some(ref exp_str) = creds.token.expiry {
                    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(exp_str) {
                        creds.token.expiry_date = Some(dt.timestamp_millis());
                    }
                }
            }
            if creds.token.expires_in.is_none() {
                creds.token.expires_in = Some(3599);
            }

            if let Ok(agy_token_json) = serde_json::to_string_pretty(&creds) {
                let _ = atomic_write(&token_path, agy_token_json.as_bytes());
            }
        } else {
            let _ = atomic_write(&token_path, data);
        }

        // 2. Write oauth_creds.json
        let oauth_path = Self::default_creds_path();
        if let Some(parent) = oauth_path.parent() {
            if parent.exists() {
                if let Some(ref creds) = parsed_creds {
                    let mut obj = serde_json::Map::new();
                    if let Some(acc) = &creds.token.access_token {
                        obj.insert(
                            "access_token".to_string(),
                            serde_json::Value::String(acc.clone()),
                        );
                    }
                    if let Some(ref_tok) = &creds.token.refresh_token {
                        obj.insert(
                            "refresh_token".to_string(),
                            serde_json::Value::String(ref_tok.clone()),
                        );
                    }
                    if let Some(id_tok) = &creds.id_token {
                        obj.insert(
                            "id_token".to_string(),
                            serde_json::Value::String(id_tok.clone()),
                        );
                    }
                    let expiry_millis = creds.token.expiry_date.or_else(|| {
                        creds.token.expiry.as_deref().and_then(|exp_str| {
                            chrono::DateTime::parse_from_rfc3339(exp_str)
                                .ok()
                                .map(|dt| dt.timestamp_millis())
                        })
                    });
                    if let Some(exp) = expiry_millis {
                        obj.insert(
                            "expiry_date".to_string(),
                            serde_json::Value::Number(exp.into()),
                        );
                    }
                    let token_type = creds.token.token_type.as_deref().unwrap_or("Bearer");
                    obj.insert(
                        "token_type".to_string(),
                        serde_json::Value::String(token_type.to_string()),
                    );
                    if let Ok(json_str) = serde_json::to_string_pretty(&obj) {
                        let _ = atomic_write(&oauth_path, json_str.as_bytes());
                    }
                }
            }
        }

        Ok(())
    }

    fn decode_keyring_value(raw: &[u8]) -> Result<Vec<u8>> {
        let trimmed = raw.strip_suffix(b"\n").unwrap_or(raw);
        if trimmed.starts_with(b"go-keyring-base64:") {
            let b64 = &trimmed[b"go-keyring-base64:".len()..];
            return Ok(BASE64_STANDARD.decode(b64)?);
        }
        if trimmed.starts_with(b"go-keyring-encoded:") {
            let hex_bytes = &trimmed[b"go-keyring-encoded:".len()..];
            return Ok(hex::decode(hex_bytes)?);
        }
        Ok(trimmed.to_vec())
    }

    fn convert_gemini_oauth_json(content: &[u8]) -> Result<Vec<u8>> {
        let file: GeminiOAuthCredentialsFile = serde_json::from_slice(content)?;
        let mut email = file.id_token_email;
        let id_token = file.id_token;
        if email.is_none() {
            if let Some(ref it) = id_token {
                if let Some(claims) = CodexJwtClaims::from_jwt(it) {
                    email = claims.email;
                }
            }
        }
        let creds = AgyCreds {
            token: AgyToken {
                access_token: file.access_token,
                refresh_token: file.refresh_token,
                expiry: None,
                expiry_date: file.expiry_date,
                token_type: file.token_type,
                expires_in: None,
            },
            id_token,
            auth_method: Some("consumer".to_string()),
            id_token_email: email,
        };
        Ok(serde_json::to_vec_pretty(&creds)?)
    }

    /// Parse identity (email, sub) from agy credentials
    pub fn parse_identity(data: &[u8]) -> Result<(String, String)> {
        let creds: AgyCreds = serde_json::from_slice(data)
            .context("Failed to parse Antigravity credentials schema")?;

        let mut email = String::new();
        let mut sub = String::new();

        if let Some(ref id_token) = creds.id_token {
            if let Some(claims) = CodexJwtClaims::from_jwt(id_token) {
                if let Some(e) = claims.email {
                    email = e;
                }
                if let Some(s) = claims.sub {
                    sub = s;
                }
            }
        }

        if email.is_empty() {
            if let Some(ref e) = creds.id_token_email {
                let trimmed = e.trim();
                if !trimmed.is_empty() {
                    email = trimmed.to_string();
                }
            }
        }

        if email.is_empty() {
            email = "unknown_google_user".to_string();
        }

        let key = if !sub.is_empty() {
            format!("google:{}", sub)
        } else {
            format!("google:{}", email)
        };

        Ok((key, email))
    }

    pub fn add(
        &self,
        alias: Option<&str>,
        store: &Store,
        crypto: &dyn CryptoProvider,
    ) -> Result<(Account, bool)> {
        let raw_data = Self::read_credentials_raw()?;
        let (key, email) = Self::parse_identity(&raw_data)?;

        let mut reg = store.load_registry()?;
        let account = Account {
            key: key.clone(),
            alias: alias.map(|s| s.to_string()),
            email: email.clone(),
            plan: Some("Google Cloud Code".to_string()),
            mode: Some("oauth".to_string()),
            added_at: Utc::now(),
            updated_at: None,
        };

        store.write_account(&key, &raw_data, crypto)?;
        let (is_update, old_key) = reg.add_or_update(account);
        if let Some(old_k) = old_key {
            if old_k != key {
                let _ = store.delete_account(&old_k);
            }
        }
        reg.active = Some(key.clone());
        store.save_registry(&reg)?;

        let saved_idx = reg
            .find_by_key_or_email(&key, &email)
            .context("Account not found in registry after saving")?;
        Ok((reg.accounts[saved_idx].clone(), is_update))
    }

    pub fn list(&self, store: &Store) -> Result<()> {
        self.list_with_header(store, false)
    }

    pub fn list_with_header(&self, store: &Store, show_app_header: bool) -> Result<()> {
        let reg = store.load_registry()?;
        if reg.accounts.is_empty() {
            if show_app_header {
                println!("{}", "Antigravity".bold().cyan());
                println!(
                    "  {}",
                    "No saved Antigravity accounts. Use `ags agy add <name>` to add one.".dimmed()
                );
            } else {
                println!(
                    "{}",
                    "No saved Antigravity accounts. Use `ags agy add <name>` to add one.".dimmed()
                );
            }
            return Ok(());
        }

        if show_app_header {
            println!("{}", "Antigravity".bold().cyan());
        }
        println!(
            "{:<3}   {:<15} {:<30} {:<18} {:<10}",
            "#", "Alias", "Email", "Plan", "Added"
        );
        println!("{}", "-".repeat(78).dimmed());

        for (idx, acc) in reg.accounts.iter().enumerate() {
            let is_active = reg.active.as_deref() == Some(&acc.key);
            let active_marker = if is_active {
                "*".green().bold().to_string()
            } else {
                " ".to_string()
            };
            let alias_str = acc.alias.as_deref().unwrap_or("-");
            let plan_str = acc.plan.as_deref().unwrap_or("Standard");
            let added_str = acc.added_at.format("%Y-%m-%d").to_string();

            let padded_alias = format!("{:<15}", alias_str);
            let padded_email = format!("{:<30}", acc.email);

            if is_active {
                println!(
                    "{:<3} {} {} {} {:<18} {:<10}",
                    idx + 1,
                    active_marker,
                    padded_alias.green().bold(),
                    padded_email.green(),
                    plan_str,
                    added_str.dimmed()
                );
            } else {
                println!(
                    "{:<3} {} {} {} {:<18} {:<10}",
                    idx + 1,
                    active_marker,
                    padded_alias,
                    padded_email,
                    plan_str,
                    added_str.dimmed()
                );
            }
        }
        Ok(())
    }

    pub fn switch(
        &self,
        query: &str,
        store: &Store,
        crypto: &dyn CryptoProvider,
    ) -> Result<String> {
        let mut reg = store.load_registry()?;
        let idx = reg.find(query)?;
        let target_account = reg.accounts[idx].clone();

        // 不再把当前凭据明文复制到 backups/；需要备份时使用 `ags export`
        // 生成独立口令加密的便携归档。
        // 1. Read and decrypt target snapshot
        let target_data = store.read_account(&target_account.key, crypto)?;

        // 3. Write target credentials to Keyring and storage
        Self::write_credentials(&target_data)?;

        // 4. Update registry
        reg.previous = reg.active.take();
        reg.active = Some(target_account.key.clone());
        store.save_registry(&reg)?;

        let display_name = target_account
            .alias
            .as_deref()
            .unwrap_or(&target_account.email);
        Ok(format!(
            "Switched Antigravity to '{}' ({})",
            display_name, target_account.email
        ))
    }

    pub fn current(&self, store: &Store) -> Result<()> {
        let raw = Self::read_credentials_raw()?;
        let (key, email) = Self::parse_identity(&raw)?;
        let reg = store.load_registry()?;

        let matched_account = reg.accounts.iter().find(|a| a.key == key);
        let alias = matched_account
            .and_then(|a| a.alias.as_deref())
            .unwrap_or("-");
        let active_match = reg.active.as_deref() == Some(&key);

        println!("{}", "Current Antigravity (agy) Account:".bold());
        println!("  Email:       {}", email.cyan());
        println!("  Alias:       {}", alias.yellow());
        println!("  Key:         {}", key.dimmed());
        println!(
            "  In Registry: {}",
            if matched_account.is_some() {
                "Yes".green()
            } else {
                "No (untracked)".red()
            }
        );
        println!(
            "  Is Active:   {}",
            if active_match {
                "Yes".green()
            } else {
                "No".yellow()
            }
        );
        Ok(())
    }

    pub fn remove(&self, query: &str, store: &Store) -> Result<String> {
        let mut reg = store.load_registry()?;
        let idx = reg.find(query)?;
        let key = reg.accounts[idx].key.clone();
        let alias = reg.accounts[idx].alias.clone();
        let email = reg.accounts[idx].email.clone();

        store.delete_account(&key)?;
        reg.remove(&key);
        store.save_registry(&reg)?;

        let name = alias.as_deref().unwrap_or(&email);
        Ok(format!(
            "Removed Antigravity account '{}' ({})",
            name, email
        ))
    }
}

impl AgentApp for AgyAgent {
    fn id(&self) -> &str {
        "agy"
    }

    fn display_name(&self) -> &str {
        "Antigravity"
    }

    fn read_active_raw(&self) -> Result<Vec<u8>> {
        Self::read_credentials_raw()
    }

    fn write_active_raw(&self, data: &[u8]) -> Result<()> {
        Self::write_credentials_raw(data)
    }

    fn parse_identity(&self, raw: &[u8]) -> Result<AccountIdentity> {
        let (key, email) = Self::parse_identity(raw)?;
        Ok(AccountIdentity {
            key,
            email,
            alias: None,
            plan: None,
            mode: Some("oauth".to_string()),
        })
    }

    fn add_account(
        &self,
        alias: Option<&str>,
        store: &Store,
        crypto: &dyn CryptoProvider,
    ) -> Result<(Account, bool)> {
        self.add(alias, store, crypto)
    }

    fn switch_account(
        &self,
        query: &str,
        store: &Store,
        crypto: &dyn CryptoProvider,
    ) -> Result<String> {
        self.switch(query, store, crypto)
    }

    fn remove_account(&self, query: &str, store: &Store) -> Result<String> {
        self.remove(query, store)
    }

    fn list_accounts(&self, store: &Store) -> Result<AccountListModel> {
        let reg = store.load_registry()?;
        let mut model = AccountListModel::new(self.id(), self.display_name());
        model.active_key = reg.active.clone();

        for (idx, acc) in reg.accounts.iter().enumerate() {
            let is_active = reg.active.as_deref() == Some(&acc.key);
            model.accounts.push(AccountDisplayItem {
                index: idx + 1,
                key: acc.key.clone(),
                alias: acc.alias.clone(),
                email: acc.email.clone(),
                plan: acc.plan.clone(),
                mode: acc.mode.clone(),
                is_active,
                added_at: Some(acc.added_at),
                store_status: Some("Stored".to_string()),
            });
        }
        Ok(model)
    }

    fn current_account(&self, store: &Store) -> Result<CurrentAccountInfo> {
        let raw = self.read_active_raw()?;
        let identity = self.parse_identity(&raw)?;
        let reg = store.load_registry()?;

        let matched = reg
            .accounts
            .iter()
            .find(|a| a.key == identity.key || a.email.eq_ignore_ascii_case(&identity.email));
        let in_registry = matched.is_some();
        let is_active = reg.active.as_deref() == Some(&identity.key);
        let store_alias = matched.and_then(|a| a.alias.clone());

        Ok(CurrentAccountInfo {
            identity,
            in_registry,
            is_active,
            store_alias,
        })
    }

    fn fetch_usage<'a>(
        &'a self,
        _store: &'a Store,
        _crypto: &'a dyn CryptoProvider,
    ) -> BoxFuture<'a, Result<UsageReport>> {
        Box::pin(async {
            let child = tokio::process::Command::new("agy")
                .args(["-p", "/usage"])
                .env_remove("AGS_KEY")
                .env_remove("AGY_KEYRING_DATA")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .context("Failed to launch `agy`; make sure the Antigravity CLI is installed and on PATH")?;

            let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
                .await
                .context("Timed out waiting for `agy -p /usage`")?
                .context("Failed to read Antigravity usage report")?;
            if !output.status.success() {
                bail!(
                    "`agy -p /usage` failed ({}); run the command directly to see details",
                    output.status
                );
            }

            let text = String::from_utf8(output.stdout)
                .context("Antigravity usage report is not valid UTF-8")?;
            if text.trim().is_empty() {
                bail!("`agy -p /usage` returned no usage report")
            }
            Ok(UsageReport::Text(text))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::env::EnvCryptoProvider;
    use chrono::TimeZone;
    use std::path::Path;
    use tempfile::tempdir;

    #[test]
    fn test_agy_identity_and_store() {
        let fake_jwt_payload = r#"{"sub":"987654321","email":"tester@gmail.com"}"#;
        let b64 = BASE64_URL_SAFE_NO_PAD.encode(fake_jwt_payload.as_bytes());
        let fake_jwt = format!("eyJhbGciOiJub25lIn0.{}.fake_sig", b64);

        let creds = AgyCreds {
            token: AgyToken {
                access_token: Some("ya29.fake-token".to_string()),
                refresh_token: Some("1//fake-refresh".to_string()),
                expiry: Some("2026-10-26T15:00:00Z".to_string()),
                expiry_date: Some(1730000000),
                ..Default::default()
            },
            id_token: Some(fake_jwt),
            auth_method: Some("consumer".to_string()),
            ..Default::default()
        };

        let raw = serde_json::to_vec(&creds).unwrap();
        let (key, email) = AgyAgent::parse_identity(&raw).unwrap();
        assert_eq!(key, "google:987654321");
        assert_eq!(email, "tester@gmail.com");

        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().to_path_buf());
        let crypto = EnvCryptoProvider::with_explicit_key(Some("synthetic-agy-test-key"));

        store.write_account(&key, &raw, &crypto).unwrap();
        let mut reg = store.load_registry().unwrap();
        reg.upsert(Account {
            key: key.clone(),
            alias: Some("work-google".to_string()),
            email,
            plan: Some("Pro".to_string()),
            mode: Some("oauth".to_string()),
            added_at: Utc::now(),
            updated_at: None,
        });
        reg.active = Some(key.clone());
        store.save_registry(&reg).unwrap();

        let loaded = store.load_registry().unwrap();
        assert_eq!(loaded.accounts.len(), 1);
        assert_eq!(loaded.active.as_deref(), Some("google:987654321"));
    }

    #[test]
    fn test_agy_oauth_token_schema() {
        let json_data = r#"{
            "token": {
                "access_token": "ya29.sample-token",
                "token_type": "Bearer",
                "refresh_token": "1//sample-refresh",
                "expiry": "2026-10-26T15:00:00Z",
                "expires_in": 3599
            },
            "auth_method": "consumer",
            "id_token_email": "direct_user@example.com"
        }"#;

        let creds: AgyCreds = serde_json::from_str(json_data).unwrap();
        assert_eq!(
            creds.id_token_email.as_deref(),
            Some("direct_user@example.com")
        );
        assert_eq!(creds.token.token_type.as_deref(), Some("Bearer"));
        assert_eq!(creds.token.expires_in, Some(3599));

        let (key, email) = AgyAgent::parse_identity(json_data.as_bytes()).unwrap();
        assert_eq!(key, "google:direct_user@example.com");
        assert_eq!(email, "direct_user@example.com");
    }

    #[test]
    fn test_agy_add_deduplication() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = EnvGuard::new();
        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().to_path_buf());
        let crypto = EnvCryptoProvider::with_explicit_key(Some("synthetic-agy-test-key"));
        let agent = AgyAgent::new();

        let fake_jwt_payload = r#"{"sub":"dedup_user_1","email":"dedup@example.com"}"#;
        let b64 = BASE64_URL_SAFE_NO_PAD.encode(fake_jwt_payload.as_bytes());
        let fake_jwt = format!("eyJhbGciOiJub25lIn0.{}.fake_sig", b64);

        let creds = AgyCreds {
            token: AgyToken {
                access_token: Some("ya29.initial_token".to_string()),
                refresh_token: Some("1//rt".to_string()),
                expiry: Some((Utc::now() + chrono::Duration::hours(1)).to_rfc3339()),
                ..Default::default()
            },
            id_token: Some(fake_jwt),
            auth_method: Some("consumer".to_string()),
            id_token_email: Some("dedup@example.com".to_string()),
        };

        let raw_json = serde_json::to_string(&creds).unwrap();
        let encoded = BASE64_STANDARD.encode(raw_json.as_bytes());
        unsafe {
            std::env::set_var("AGY_KEYRING_DATA", &encoded);
        }

        // 1. Initial add
        let (acc1, is_update1) = agent.add(Some("first-alias"), &store, &crypto).unwrap();
        assert!(!is_update1);
        assert_eq!(acc1.email, "dedup@example.com");
        assert_eq!(acc1.alias.as_deref(), Some("first-alias"));

        let reg1 = store.load_registry().unwrap();
        assert_eq!(reg1.accounts.len(), 1);
        assert_eq!(reg1.active.as_deref(), Some("google:dedup_user_1"));

        // 2. Duplicate add with new alias -> should overwrite existing
        let (acc2, is_update2) = agent.add(Some("second-alias"), &store, &crypto).unwrap();
        assert!(is_update2);
        assert_eq!(acc2.email, "dedup@example.com");
        assert_eq!(acc2.alias.as_deref(), Some("second-alias"));

        let reg2 = store.load_registry().unwrap();
        assert_eq!(reg2.accounts.len(), 1);
        assert_eq!(reg2.accounts[0].alias.as_deref(), Some("second-alias"));
        assert!(reg2.accounts[0].updated_at.is_some());
    }

    use crate::util::TEST_ENV_LOCK as ENV_LOCK;

    struct EnvGuard {
        saved_antigravity_home: Option<String>,
        saved_agy_home: Option<String>,
        saved_home: Option<String>,
        saved_agy_keyring_data: Option<String>,
    }

    impl EnvGuard {
        fn new() -> Self {
            Self {
                saved_antigravity_home: env::var("ANTIGRAVITY_HOME").ok(),
                saved_agy_home: env::var("AGY_HOME").ok(),
                saved_home: env::var("HOME").ok(),
                saved_agy_keyring_data: env::var("AGY_KEYRING_DATA").ok(),
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.saved_antigravity_home {
                Some(val) => unsafe { env::set_var("ANTIGRAVITY_HOME", val) },
                None => unsafe { env::remove_var("ANTIGRAVITY_HOME") },
            }
            match &self.saved_agy_home {
                Some(val) => unsafe { env::set_var("AGY_HOME", val) },
                None => unsafe { env::remove_var("AGY_HOME") },
            }
            match &self.saved_home {
                Some(val) => unsafe { env::set_var("HOME", val) },
                None => unsafe { env::remove_var("HOME") },
            }
            match &self.saved_agy_keyring_data {
                Some(val) => unsafe { env::set_var("AGY_KEYRING_DATA", val) },
                None => unsafe { env::remove_var("AGY_KEYRING_DATA") },
            }
        }
    }

    #[test]
    fn test_agy_paths_priorities() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = EnvGuard::new();

        unsafe {
            env::remove_var("ANTIGRAVITY_HOME");
            env::remove_var("AGY_HOME");
        }

        // Priority 3: standard home
        let d = default_dir();
        assert!(d.ends_with(Path::new(".gemini").join("antigravity-cli")));
        assert_eq!(default_token_path(), d.join("antigravity-oauth-token"));
        assert!(default_creds_path().ends_with(Path::new(".gemini").join("oauth_creds.json")));
        assert_eq!(AgyAgent::default_token_path(), default_token_path());
        assert_eq!(AgyAgent::default_creds_path(), default_creds_path());

        // Priority 2: AGY_HOME overrides standard home
        unsafe {
            env::set_var("AGY_HOME", "   /tmp/custom-agy   ");
        }
        assert_eq!(default_dir(), PathBuf::from("/tmp/custom-agy"));
        assert_eq!(
            default_token_path(),
            PathBuf::from("/tmp/custom-agy/antigravity-oauth-token")
        );
        assert_eq!(
            default_creds_path(),
            PathBuf::from("/tmp/custom-agy/oauth_creds.json")
        );

        // Priority 1: ANTIGRAVITY_HOME takes highest precedence
        unsafe {
            env::set_var("ANTIGRAVITY_HOME", "   /tmp/custom-antigravity   ");
        }
        assert_eq!(default_dir(), PathBuf::from("/tmp/custom-antigravity"));
        assert_eq!(
            default_token_path(),
            PathBuf::from("/tmp/custom-antigravity/antigravity-oauth-token")
        );
        assert_eq!(
            default_creds_path(),
            PathBuf::from("/tmp/custom-antigravity/oauth_creds.json")
        );
    }

    #[test]
    fn test_agy_agent_app_trait_implementation() {
        let agent = AgyAgent::new();
        assert_eq!(agent.id(), "agy");
        assert_eq!(agent.display_name(), "Antigravity");

        let fake_jwt_payload = r#"{"sub":"sub-agy-1","email":"agy-user@gmail.com"}"#;
        let header = BASE64_URL_SAFE_NO_PAD.encode(b"{\"alg\":\"none\"}");
        let payload = BASE64_URL_SAFE_NO_PAD.encode(fake_jwt_payload.as_bytes());
        let fake_id_token = format!("{}.{}.sig", header, payload);

        let creds_json = serde_json::json!({
            "token": {
                "access_token": "ya29.sample",
                "refresh_token": "1//refresh"
            },
            "id_token": fake_id_token
        });

        let raw_bytes = serde_json::to_vec(&creds_json).unwrap();
        let identity = agent.parse_identity(&raw_bytes).unwrap();
        assert_eq!(identity.key, "google:sub-agy-1");
        assert_eq!(identity.email, "agy-user@gmail.com");
        assert_eq!(identity.mode.as_deref(), Some("oauth"));

        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().join("store"));
        let list_model = agent.list_accounts(&store).unwrap();
        assert_eq!(list_model.app_id, "agy");
        assert!(list_model.is_empty());
    }

    #[test]
    fn test_parse_quota_groups_recognizes_agy_tsv_and_sorts_windows() {
        let text = "Gemini Models\tWeekly Limit Remaining\t92%\t2027-01-07T06:43:35Z\n\
                    Gemini Models\tFive Hour Limit Remaining\t100%\t2027-01-01T12:14:33Z\n";
        let observed_at = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
        let groups = parse_quota_groups_at(text, observed_at).expect("valid AGY TSV");

        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name.as_deref(), Some("Gemini Models"));
        assert_eq!(groups[0].quotas.len(), 2);

        let five_hour = &groups[0].quotas[0];
        assert_eq!(five_hour.window_type, "5h");
        assert_eq!(five_hour.display_label, "5h");
        assert_eq!(five_hour.remaining_percent, 100.0);
        assert_eq!(five_hour.used_percent, 0.0);
        assert_eq!(
            five_hour.reset_at.as_ref().map(|reset| reset.at),
            Some(Utc.with_ymd_and_hms(2027, 1, 1, 12, 14, 33).unwrap())
        );
        assert!(five_hour
            .resets_in_text
            .as_deref()
            .is_some_and(|text| text.starts_with("resets in ")));

        let weekly = &groups[0].quotas[1];
        assert_eq!(weekly.window_type, "weekly");
        assert_eq!(weekly.display_label, "Weekly");
        assert_eq!(weekly.remaining_percent, 92.0);
        assert_eq!(weekly.used_percent, 8.0);
        assert!(weekly.resets_in_text.is_some());
        assert!(!weekly
            .reset_display_text()
            .unwrap()
            .contains("2027-01-07T06:43:35Z"));
    }

    #[test]
    fn test_parse_quota_groups_handles_expired_reset_and_multiple_groups() {
        let observed_at = Utc.with_ymd_and_hms(2027, 1, 10, 0, 0, 0).unwrap();
        let text = "Other Group\tWeekly Limit Remaining\t40%\t2027-01-07T06:43:35Z\n\
                    Gemini Models\tWeekly Limit Remaining\t92%\t2027-01-07T06:43:35Z\n\
                    Gemini Models\tFive Hour Limit Remaining\t100%\t2027-01-01T12:14:33Z\n";
        let groups = parse_quota_groups_at(text, observed_at).expect("valid AGY TSV");

        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].name.as_deref(), Some("Gemini Models"));
        assert_eq!(groups[1].name.as_deref(), Some("Other Group"));
        assert_eq!(groups[0].quotas.len(), 2);
        assert_eq!(groups[1].quotas.len(), 1);
        for quota in groups.iter().flat_map(|group| &group.quotas) {
            assert!(quota.reset_at.is_none());
            assert_eq!(quota.resets_in_text.as_deref(), Some("resets soon"));
            assert_eq!(quota.reset_display_text().as_deref(), Some("resets soon"));
        }
    }

    #[test]
    fn test_parse_quota_groups_rejects_unknown_or_malformed_input() {
        assert!(parse_quota_groups("").is_none());
        assert!(parse_quota_groups("Gemini  5h  80%\n").is_none());
        assert!(parse_quota_groups(
            "Gemini Models\tWeekly Limit Remaining\t92%\t2027-01-07T06:43:35Z\n\
             Gemini Models\tWeekly Limit Remaining\t90%\t2027-01-08T06:43:35Z\n"
        )
        .is_none());
        assert!(parse_quota_groups(
            "Gemini Models\tWeekly Limit Remaining\t92%\tnot-a-timestamp\n"
        )
        .is_none());
        for percent in ["-1%", "101%", "abc%", "NaN%", "inf%", "92"] {
            let line =
                format!("Gemini Models\tWeekly Limit Remaining\t{percent}\t2027-01-07T06:43:35Z\n");
            assert!(parse_quota_groups(&line).is_none(), "{percent}");
        }
        assert!(parse_quota_groups(
            "Gemini Models\tWeekly Limit Remaining\t92%\t2027-01-07T06:43:35Z\nextra\n"
        )
        .is_none());
        assert!(parse_quota_groups(
            "Gemini Models\tUnknown Limit Remaining\t92%\t2027-01-07T06:43:35Z\n"
        )
        .is_none());
    }
}
