//! 使用已保存账号运行独立的 Codex 会话。
//!
//! 该模块保持真实 `CODEX_HOME` 不变（配置、Skills、sessions 与数据库继续共享），
//! 只把认证材料保存在内存中，并通过外部 app-server 的 `chatgptAuthTokens`
//! 登录流程注入。桌面默认 `auth.json` 不会在本流程中被读取或改写。

use crate::crypto::CryptoProvider;
use crate::vault::{classify_snapshot, snapshot_aes_scheme, Account, SnapshotFrame, Store};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{SecondsFormat, Utc};
#[cfg(unix)]
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
#[cfg(unix)]
use std::collections::{HashMap, HashSet};
use std::env;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio::time::timeout;
#[cfg(unix)]
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
#[cfg(unix)]
use tokio_tungstenite::tungstenite::Message;

/// Codex CLI 的最低兼容版本。0.179 与 0.180 均提供 `chatgptAuthTokens` 登录、
/// 刷新回调、`currentAccountOnly` 与 `cli_resume_account_check`；本模块会阻断
/// `accountSession/*` 切换并强制账号范围历史过滤。
pub const MIN_SUPPORTED_CODEX_VERSION: (u64, u64, u64) = (0, 179, 0);

/// 官方 OAuth 刷新入口。CLI 路径只使用该地址，不会被环境变量覆盖。
pub const OFFICIAL_REFRESH_ENDPOINT: &str = "https://auth.openai.com/oauth/token";
/// Codex 官方公开 OAuth client id。
pub const OFFICIAL_OAUTH_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";

const MAX_FRAME: usize = 128 * 1024 * 1024;
/// 官方 Remote WebSocket 客户端缺省的不分片消息上限为 16 MiB；TUI 桥接应
/// 保持在客户端默认可接受范围内，避免超限帧导致官方 TUI 连接失败。
const MAX_PENDING: usize = 128;
const RPC_TIMEOUT: Duration = Duration::from_secs(30);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const VERSION_TIMEOUT: Duration = Duration::from_secs(10);
/// 小于 app-server 的外部刷新截止时间（10 秒），留出响应写回与清理时间。
const REFRESH_TIMEOUT: Duration = Duration::from_secs(7);
const REFRESH_DEADLINE: Duration = Duration::from_secs(8);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_TOKEN_BYTES: usize = 128 * 1024;
const MAX_REFRESH_RESPONSE_BYTES: usize = 128 * 1024;

const HISTORY_BOUNDARY_NOTE: &str = "History note: this session shares CODEX_HOME with desktop Codex; \
thread lists and searches are restricted with currentAccountOnly=true. Resume/fork require rollout metadata \
owned by the selected account; untagged legacy threads may still be listed but cannot be resumed or forked here.";

/// 运行隔离 Codex 会话的配置。
///
/// CLI 默认使用 `codex`、真实 `CODEX_HOME` 与官方刷新地址。测试或嵌入调用可通过
/// 构造本结构替换可执行文件、工作目录和本地 mock 刷新入口；不要把该结构暴露为
/// 命令行参数。
#[derive(Clone, Debug)]
pub struct CodexRunOptions {
    pub codex_executable: PathBuf,
    pub codex_home: PathBuf,
    pub working_dir: PathBuf,
    pub refresh_endpoint: Option<String>,
    pub refresh_client_id: Option<String>,
    pub socket_parent: Option<PathBuf>,
    pub print_identity: bool,
}

impl CodexRunOptions {
    pub fn from_environment() -> Result<Self> {
        let working_dir = env::current_dir().context("cannot resolve current working directory")?;
        Ok(Self {
            codex_executable: PathBuf::from("codex"),
            codex_home: resolve_codex_home(&working_dir)?,
            working_dir,
            refresh_endpoint: None,
            refresh_client_id: None,
            socket_parent: None,
            print_identity: true,
        })
    }
}

/// 解析真实 `CODEX_HOME`。只读取官方 `CODEX_HOME`，不读取或修改 `auth.json`。
///
/// 行为与官方 `codex_utils_home_dir::find_codex_home` 一致：显式设置时该目录
/// 必须存在且为目录并会规范化；未设置时返回 `~/.codex`，不要求其已存在。
pub fn resolve_codex_home(working_dir: &Path) -> Result<PathBuf> {
    let configured = env::var_os("CODEX_HOME");
    resolve_codex_home_from_env(configured.as_deref(), working_dir)
}

fn resolve_codex_home_from_env(
    codex_home: Option<&std::ffi::OsStr>,
    working_dir: &Path,
) -> Result<PathBuf> {
    if let Some(value) = codex_home {
        if value.is_empty() || value.to_string_lossy().trim().is_empty() {
            bail!("CODEX_HOME is set but empty; unset it or provide a valid directory");
        }
        let raw = PathBuf::from(value);
        let path = if raw.is_absolute() {
            raw
        } else {
            working_dir.join(raw)
        };
        let metadata = fs::metadata(&path).with_context(|| {
            format!(
                "CODEX_HOME points to {}, but that path does not exist or is unreadable",
                path.display()
            )
        })?;
        if !metadata.is_dir() {
            bail!(
                "CODEX_HOME points to {}, but that path is not a directory",
                path.display()
            );
        }
        return path
            .canonicalize()
            .with_context(|| format!("failed to canonicalize CODEX_HOME {}", path.display()));
    }
    let home = dirs::home_dir().context("cannot determine home directory for CODEX_HOME")?;
    Ok(home.join(".codex"))
}

/// 使用指定已保存账号运行独立 Codex 会话。
///
/// 不切换注册表 active、不修改桌面默认 `auth.json`，返回 Codex TUI 的退出码。
pub async fn run_codex_isolated(
    store: &Store,
    crypto: &dyn CryptoProvider,
    query: &str,
    codex_args: &[String],
) -> Result<i32> {
    let options = CodexRunOptions::from_environment()?;
    run_codex_isolated_with_options(store, crypto, query, codex_args, options).await
}

/// 与 [`run_codex_isolated`] 相同，但显式指定真实 `CODEX_HOME` 路径。
pub async fn run_codex_isolated_at_home(
    store: &Store,
    crypto: &dyn CryptoProvider,
    query: &str,
    codex_args: &[String],
    codex_home: &Path,
) -> Result<i32> {
    let working_dir = env::current_dir().context("cannot resolve current working directory")?;
    let options = CodexRunOptions {
        codex_executable: PathBuf::from("codex"),
        codex_home: codex_home.to_path_buf(),
        working_dir,
        refresh_endpoint: None,
        refresh_client_id: None,
        socket_parent: None,
        print_identity: true,
    };
    run_codex_isolated_with_options(store, crypto, query, codex_args, options).await
}

/// 可注入运行配置的入口，供测试使用；CLI 只调用上面的公开入口。
pub async fn run_codex_isolated_with_options(
    store: &Store,
    crypto: &dyn CryptoProvider,
    query: &str,
    codex_args: &[String],
    options: CodexRunOptions,
) -> Result<i32> {
    validate_codex_args(codex_args)?;
    let registry = store.load_registry()?;
    let index = registry.find(query)?;
    let account = registry.accounts[index].clone();
    validate_registry_principal_uniqueness(&registry, store, crypto)?;
    let raw = store.read_account(&account.key, crypto).with_context(|| {
        format!(
            "failed to load saved Codex account '{}'",
            display_account(&account)
        )
    })?;
    let snapshot = CredentialSnapshot::parse(&raw, Some(&account))?;
    validate_registry_match(&account, &snapshot.identity)?;

    let endpoint = options
        .refresh_endpoint
        .clone()
        .unwrap_or_else(|| OFFICIAL_REFRESH_ENDPOINT.to_string());
    let client_id = options
        .refresh_client_id
        .clone()
        .unwrap_or_else(|| OFFICIAL_OAUTH_CLIENT_ID.to_string());

    let coordinator = RefreshCoordinator::new(
        store.clone(),
        crypto,
        &account,
        snapshot,
        endpoint,
        client_id,
    )?;

    let codex_version = check_codex_version(&options).await?;
    if options.print_identity {
        eprintln!(
            "Codex isolated session: {}",
            coordinator.identity().describe_for_display(&account)
        );
        eprintln!("{HISTORY_BOUNDARY_NOTE}");
    }

    run_isolated_bridge(store, &options, &coordinator, codex_args, codex_version).await
}

fn display_account(account: &Account) -> String {
    account
        .alias
        .clone()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| account.email.clone())
}

fn validate_registry_match(account: &Account, identity: &CodexIdentity) -> Result<()> {
    if let Some(email) = identity.email.as_deref().filter(|v| !v.is_empty()) {
        if !account.email.is_empty()
            && account.email != "unknown_codex_user"
            && account.email != "api_key_user"
            && !account.email.eq_ignore_ascii_case(email)
        {
            bail!(
                "saved credential identity does not match registry account '{}'; re-add this account with `ags codex add`",
                display_account(account)
            );
        }
    }
    if account.key.starts_with("codex:") {
        let scoped_key = format!("codex:{}:{}", identity.account_id, identity.user_id);
        if account.key == scoped_key {
            return Ok(());
        }
        let suffix = &account.key["codex:".len()..];
        if suffix.split(':').count() == 2 {
            bail!(
                "saved credential belongs to a different ChatGPT workspace/account than registry key for '{}'; re-add this account with `ags codex add`",
                display_account(account)
            );
        }
        let matches_user = !suffix.is_empty()
            && (suffix == identity.user_id
                || identity
                    .emails()
                    .iter()
                    .any(|email| suffix.eq_ignore_ascii_case(email)));
        if !matches_user && !account.key.starts_with("codex:unknown") {
            // 旧版快照可能以 email 或 opaque subject 作为 key；只要 email 一致就允许兼容。
            let email_matches = identity
                .email
                .as_deref()
                .is_some_and(|email| account.email.eq_ignore_ascii_case(email));
            if !email_matches {
                bail!(
                    "saved credential identity does not match registry key for '{}'; re-add this account with `ags codex add`",
                    display_account(account)
                );
            }
        }
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
struct CodexIdentity {
    account_id: String,
    user_id: String,
    email: Option<String>,
    plan_type: Option<String>,
    fedramp: bool,
}

impl CodexIdentity {
    fn same_principal(&self, other: &Self) -> bool {
        self.account_id == other.account_id && self.user_id == other.user_id
    }

    fn emails(&self) -> Vec<&str> {
        self.email.as_deref().into_iter().collect()
    }

    fn ensure_same_principal(&self, other: &Self) -> Result<()> {
        if !self.same_principal(other) {
            bail!("refreshed credential belongs to a different ChatGPT account or workspace; re-login required");
        }
        if let (Some(a), Some(b)) = (&self.email, &other.email) {
            if !a.eq_ignore_ascii_case(b) {
                bail!("refreshed credential email changed; re-login required");
            }
        }
        Ok(())
    }

    fn describe_for_display(&self, account: &Account) -> String {
        let plan = self.plan_type.as_deref().unwrap_or("unknown");
        let kind = match plan.to_ascii_lowercase().as_str() {
            "team"
            | "business"
            | "enterprise"
            | "ent_cbp"
            | "ent26"
            | "edu"
            | "education"
            | "prolite"
            | "self_serve_business_prolite"
            | "self_serve_business_usage_based"
            | "enterprise_cbp_automation"
            | "enterprise_cbp_usage_based" => "Team/Workspace",
            "free" | "go" | "plus" | "pro" | "edu_plus" | "edu_pro" => "Personal",
            _ => "ChatGPT",
        };
        let email = self.email.as_deref().unwrap_or(&account.email);
        let label = display_account(account);
        let workspace = if self.account_id.is_empty() {
            "-"
        } else {
            &self.account_id
        };
        let fedramp = if self.fedramp { ", fedramp=true" } else { "" };
        format!(
            "alias='{label}', email='{email}', kind={kind}, plan={plan}, workspace={workspace}, user={}{}",
            safe_terminal_text(&self.user_id),
            fedramp,
            label = safe_terminal_text(&label),
            email = safe_terminal_text(email),
            workspace = safe_terminal_text(workspace),
        )
    }
}

fn safe_terminal_text(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                '?'
            } else {
                character
            }
        })
        .collect()
}

impl fmt::Debug for CodexIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodexIdentity")
            .field("account_id", &self.account_id)
            .field("user_id", &self.user_id)
            .field("plan_type", &self.plan_type)
            .field("fedramp", &self.fedramp)
            .finish()
    }
}

#[derive(Clone)]
struct CredentialSnapshot {
    access_token: String,
    refresh_token: Option<String>,
    id_token: Option<String>,
    identity: CodexIdentity,
    raw: Value,
}

impl fmt::Debug for CredentialSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialSnapshot")
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("id_token", &self.id_token.as_ref().map(|_| "<redacted>"))
            .field("identity", &self.identity)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct CredentialFile {
    #[serde(default)]
    auth_mode: Option<String>,
    #[serde(default)]
    tokens: Option<CredentialTokens>,
}

#[derive(Debug, Deserialize)]
struct CredentialTokens {
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    account_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawJwtClaims {
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default, rename = "https://api.openai.com/auth")]
    auth: Option<RawAuthClaim>,
    #[serde(default, rename = "https://api.openai.com/profile")]
    profile: Option<RawProfileClaim>,
}

#[derive(Debug, Deserialize)]
struct RawAuthClaim {
    #[serde(default)]
    chatgpt_account_id: Option<String>,
    #[serde(default)]
    chatgpt_user_id: Option<String>,
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    chatgpt_plan_type: Option<String>,
    #[serde(default)]
    chatgpt_account_is_fedramp: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct RawProfileClaim {
    #[serde(default)]
    email: Option<String>,
}

#[derive(Clone)]
struct JwtIdentity {
    sub: Option<String>,
    email: Option<String>,
    account_id: Option<String>,
    user_id: Option<String>,
    plan_type: Option<String>,
    fedramp: bool,
}

impl CredentialSnapshot {
    fn parse(raw_bytes: &[u8], registry_account: Option<&Account>) -> Result<Self> {
        let raw: Value = serde_json::from_slice(raw_bytes)
            .map_err(|_| anyhow::anyhow!("saved Codex credential snapshot is not valid JSON"))?;
        if !raw.is_object() {
            bail!("saved Codex credential snapshot must be a JSON object");
        }
        let file: CredentialFile = serde_json::from_value(raw.clone()).map_err(|_| {
            anyhow::anyhow!("saved Codex credential snapshot has an invalid schema")
        })?;
        if let Some(mode) = file.auth_mode.as_deref() {
            if !mode.eq_ignore_ascii_case("chatgpt") {
                bail!(
                    "isolated Codex run requires a ChatGPT OAuth account; saved account uses auth_mode='{mode}'. Re-add it after `codex login`."
                );
            }
        }
        let tokens = file.tokens.ok_or_else(|| {
            anyhow::anyhow!(
                "saved Codex account has no ChatGPT OAuth tokens; API-key snapshots cannot run in isolated mode. Re-add this account after `codex login`."
            )
        })?;
        let access_token = validate_token_text(tokens.access_token.as_deref(), "access_token")?;
        let refresh_token = tokens
            .refresh_token
            .as_deref()
            .map(|v| validate_token_text(Some(v), "refresh_token"))
            .transpose()?;
        let id_token = tokens
            .id_token
            .as_deref()
            .map(|v| validate_token_text(Some(v), "id_token"))
            .transpose()?;

        let access = parse_jwt_identity(&access_token, "access_token")?;
        let id = id_token
            .as_deref()
            .map(|token| parse_jwt_identity(token, "id_token"))
            .transpose()?;

        let account_id = merge_required_claim(
            "ChatGPT workspace/account id",
            access.account_id.as_deref(),
            id.as_ref().and_then(|v| v.account_id.as_deref()),
            tokens.account_id.as_deref(),
        )?;
        let user_id = merge_required_claim(
            "ChatGPT user id",
            access.user_id.as_deref(),
            id.as_ref().and_then(|v| v.user_id.as_deref()),
            None,
        )
        .or_else(|_| {
            // 旧 token 可能只有 sub；在没有 auth claim 时兼容。
            access
                .sub
                .as_deref()
                .or_else(|| id.as_ref().and_then(|v| v.sub.as_deref()))
                .map(str::to_owned)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "saved Codex token has no ChatGPT user identity; re-login required"
                    )
                })
        })?;

        let access_email = access.email.clone();
        let id_email = id.as_ref().and_then(|v| v.email.clone());
        if let (Some(a), Some(b)) = (&access_email, &id_email) {
            if !a.eq_ignore_ascii_case(b) {
                bail!("saved Codex access_token and id_token belong to different users; re-login required");
            }
        }
        let email = access_email.or(id_email).or_else(|| {
            registry_account
                .map(|a| a.email.clone())
                .filter(|v| !v.is_empty())
        });
        let plan_type = access
            .plan_type
            .or_else(|| id.as_ref().and_then(|v| v.plan_type.clone()))
            .or_else(|| registry_account.and_then(|a| a.plan.clone()))
            .map(|value| normalize_plan_type(&value))
            .filter(|value| !value.is_empty());
        let fedramp = access.fedramp || id.as_ref().is_some_and(|v| v.fedramp);

        Ok(Self {
            access_token,
            refresh_token,
            id_token,
            identity: CodexIdentity {
                account_id,
                user_id,
                email,
                plan_type,
                fedramp,
            },
            raw,
        })
    }

    fn login_params(&self) -> Value {
        json!({
            "type": "chatgptAuthTokens",
            "accessToken": self.access_token,
            "chatgptAccountId": self.identity.account_id,
            "chatgptPlanType": self.identity.plan_type,
        })
    }

    fn refresh_result(&self) -> Value {
        json!({
            "accessToken": self.access_token,
            "chatgptAccountId": self.identity.account_id,
            "chatgptPlanType": self.identity.plan_type,
        })
    }
}

fn validate_token_text(value: Option<&str>, field: &str) -> Result<String> {
    let token = value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("saved Codex credentials are missing {field}; re-login required")
        })?;
    if token.len() > MAX_TOKEN_BYTES || token.contains(['\r', '\n', '\0']) {
        bail!("saved Codex {field} is malformed; re-login required");
    }
    Ok(token.to_string())
}

fn merge_required_claim(
    label: &str,
    first: Option<&str>,
    second: Option<&str>,
    third: Option<&str>,
) -> Result<String> {
    let values: Vec<&str> = [first, second, third]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .collect();
    if values.is_empty() {
        bail!("saved Codex token is missing {label}; re-login required");
    }
    if values.iter().any(|v| *v != values[0]) {
        bail!("saved Codex token has inconsistent {label}; re-login required");
    }
    Ok(values[0].to_string())
}

fn parse_jwt_identity(token: &str, field: &str) -> Result<JwtIdentity> {
    let mut parts = token.split('.');
    let _header = parts.next();
    let payload = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("saved Codex {field} is not a JWT; re-login required"))?;
    if parts.next().is_none() || parts.next().is_some() {
        bail!("saved Codex {field} is not a JWT; re-login required");
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .or_else(|_| URL_SAFE.decode(payload))
        .map_err(|_| {
            anyhow::anyhow!("saved Codex {field} has invalid JWT encoding; re-login required")
        })?;
    let claims: RawJwtClaims = serde_json::from_slice(&decoded).map_err(|_| {
        anyhow::anyhow!("saved Codex {field} has invalid JWT claims; re-login required")
    })?;
    let auth = claims.auth.unwrap_or(RawAuthClaim {
        chatgpt_account_id: None,
        chatgpt_user_id: None,
        user_id: None,
        chatgpt_plan_type: None,
        chatgpt_account_is_fedramp: None,
    });
    let email = claims.email.filter(|v| !v.trim().is_empty()).or_else(|| {
        claims
            .profile
            .and_then(|p| p.email)
            .filter(|v| !v.trim().is_empty())
    });
    Ok(JwtIdentity {
        sub: claims.sub.filter(|v| !v.trim().is_empty()),
        email,
        account_id: auth.chatgpt_account_id.filter(|v| !v.trim().is_empty()),
        user_id: auth
            .chatgpt_user_id
            .or(auth.user_id)
            .filter(|v| !v.trim().is_empty()),
        plan_type: auth.chatgpt_plan_type.filter(|v| !v.trim().is_empty()),
        fedramp: auth.chatgpt_account_is_fedramp.unwrap_or(false),
    })
}

fn normalize_plan_type(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "education" => "edu".to_string(),
        "hc" => "enterprise".to_string(),
        _ => trimmed.to_string(),
    }
}

fn plan_type_display(raw: &str) -> Option<&'static str> {
    match normalize_plan_type(raw).to_ascii_lowercase().as_str() {
        "free" => Some("free"),
        "go" => Some("go"),
        "plus" => Some("plus"),
        "pro" => Some("pro"),
        "prolite" => Some("prolite"),
        "promax" => Some("promax"),
        "team" => Some("team"),
        "self_serve_business_prolite" => Some("self_serve_business_prolite"),
        "self_serve_business_usage_based" => Some("self_serve_business_usage_based"),
        "business" => Some("business"),
        "ent26" => Some("ent26"),
        "hc_consumption" => Some("hc_consumption"),
        "law" => Some("law"),
        "finserv" => Some("finserv"),
        "enterprise_cbp_automation" => Some("enterprise_cbp_automation"),
        "enterprise_cbp_usage_based" => Some("enterprise_cbp_usage_based"),
        "enterprise" => Some("enterprise"),
        "edu" => Some("edu"),
        "edu_plus" => Some("edu_plus"),
        "edu_pro" => Some("edu_pro"),
        "sci" => Some("sci"),
        "sci_plus" => Some("sci_plus"),
        "unknown" => Some("unknown"),
        _ => None,
    }
}

fn plans_equivalent(left: &str, right: &str) -> bool {
    match (plan_type_display(left), plan_type_display(right)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// 验证并抽取命令行透传给 Codex 的参数，不修改用户参数。
///
/// 只拦截会改变远端连接或认证/Provider 路由的选项；`-p/--profile` 与模型参数等
/// 正常 TUI 选项会原样保留。
fn validate_codex_args(codex_args: &[String]) -> Result<()> {
    let mut i = 0usize;
    let mut first_positional: Option<&str> = None;
    while i < codex_args.len() {
        let arg = &codex_args[i];
        if arg == "--" {
            break;
        }
        if arg == "--remote"
            || arg.starts_with("--remote=")
            || arg == "--remote-auth-token-env"
            || arg.starts_with("--remote-auth-token-env=")
        {
            bail!("隔离会话已管理 --remote 连接；不允许在 Codex 参数中指定远端端点");
        }
        if arg == "--oss" || arg == "--local-provider" || arg.starts_with("--local-provider=") {
            bail!("隔离会话绑定已保存的 ChatGPT 账号，不能同时使用 --oss/--local-provider");
        }
        if arg == "--cloud" {
            bail!("隔离会话只运行本地 Codex TUI，不允许使用 --cloud 发起云端会话");
        }
        if arg == "-c" || arg == "--config" {
            let value = codex_args
                .get(i + 1)
                .ok_or_else(|| anyhow::anyhow!("Codex 参数 {arg} 缺少配置值，已拒绝启动"))?;
            if sensitive_config_override(value) {
                bail!("隔离会话禁止通过 {arg} 修改认证或 Provider 路由配置");
            }
            i += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--config=") {
            if sensitive_config_override(value) {
                bail!("隔离会话禁止通过 --config 修改认证或 Provider 路由配置");
            }
            i += 1;
            continue;
        }
        if arg.starts_with("-c") && arg.len() > 2 {
            let value = &arg[2..];
            if sensitive_config_override(value) {
                bail!("隔离会话禁止通过 -c 修改认证或 Provider 路由配置");
            }
            i += 1;
            continue;
        }

        if matches!(
            arg.as_str(),
            "-p" | "--profile"
                | "-m"
                | "--model"
                | "-C"
                | "--cd"
                | "-s"
                | "--sandbox"
                | "-a"
                | "--ask-for-approval"
                | "--local-provider"
                | "-i"
                | "--image"
                | "--add-dir"
                | "--enable"
                | "--disable"
                | "--env"
        ) {
            if let Some(value) = codex_args.get(i + 1) {
                if matches!(arg.as_str(), "-p" | "--profile") && value.trim().is_empty() {
                    bail!("Codex profile 不能为空");
                }
            }
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        if first_positional.is_none() {
            first_positional = Some(arg);
        }
        i += 1;
    }

    if let Some(command) = first_positional {
        const SUPPORTED_INTERACTIVE_COMMANDS: &[&str] = &["resume", "fork"];
        const OTHER_CODEX_COMMANDS: &[&str] = &[
            "agents",
            "app",
            "app-server",
            "archive",
            "completion",
            "debug",
            "delete",
            "doctor",
            "e",
            "exec",
            "exec-server",
            "features",
            "help",
            "login",
            "logout",
            "mcp",
            "migrate-nfs-db",
            "migrate-rollouts",
            "plugin",
            "queue",
            "remote-control",
            "review",
            "sandbox",
            "unarchive",
            "update",
        ];
        if OTHER_CODEX_COMMANDS.contains(&command)
            && !SUPPORTED_INTERACTIVE_COMMANDS.contains(&command)
        {
            bail!(
                "隔离会话仅支持交互式 Codex TUI 与 resume/fork，不允许运行 Codex 子命令 '{command}'；认证由 ags codex run 管理"
            );
        }
    }
    let _ = extract_profile_arg(codex_args)?;
    Ok(())
}

fn validate_registry_principal_uniqueness(
    registry: &crate::vault::Registry,
    store: &Store,
    crypto: &dyn CryptoProvider,
) -> Result<()> {
    let mut seen: HashMap<(String, String), String> = HashMap::new();
    for account in &registry.accounts {
        let raw = match store.read_account(&account.key, crypto) {
            Ok(raw) => raw,
            Err(_) => continue,
        };
        let Ok(snapshot) = CredentialSnapshot::parse(&raw, Some(account)) else {
            continue;
        };
        let principal = (
            snapshot.identity.account_id.clone(),
            snapshot.identity.user_id.clone(),
        );
        if let Some(existing) = seen.insert(principal, account.key.clone()) {
            bail!(
                "注册表中账号 '{}' 与 '{}' 对应同一个 ChatGPT 用户和工作区，无法安全确定刷新所有权；请先删除重复账号并重新添加",
                existing,
                account.key
            );
        }
    }
    Ok(())
}

fn extract_profile_arg(codex_args: &[String]) -> Result<Option<String>> {
    let mut i = 0usize;
    let mut profile = None;
    while i < codex_args.len() {
        let arg = &codex_args[i];
        if arg == "--" {
            break;
        }
        if arg == "-p" || arg == "--profile" {
            let value = codex_args
                .get(i + 1)
                .ok_or_else(|| anyhow::anyhow!("Codex profile 选项缺少参数值"))?;
            let trimmed = value.trim();
            if trimmed.is_empty() || trimmed.contains(['\r', '\n', '\0']) {
                bail!("Codex profile 参数无效");
            }
            profile = Some(trimmed.to_string());
            i += 2;
            continue;
        }
        if let Some(value) = arg
            .strip_prefix("--profile=")
            .or_else(|| arg.strip_prefix("-p").filter(|v| !v.is_empty()))
        {
            let trimmed = value.trim();
            if trimmed.is_empty() || trimmed.contains(['\r', '\n', '\0']) {
                bail!("Codex profile 参数无效");
            }
            profile = Some(trimmed.to_string());
        }
        i += 1;
    }
    Ok(profile)
}

fn sensitive_config_override(value: &str) -> bool {
    let key = value.split('=').next().unwrap_or(value).trim();
    let key = key.trim_matches(|c| c == '"' || c == '\'');
    sensitive_key(key)
}

fn sensitive_key(key: &str) -> bool {
    let normalized = key.trim().trim_matches(|c| c == '"' || c == '\'');
    let root = normalized
        .split(['.', '[', ':'])
        .next()
        .unwrap_or("")
        .trim();
    matches!(
        root,
        "profile"
            | "profiles"
            | "model_provider"
            | "model_providers"
            | "chatgpt_base_url"
            | "openai_base_url"
            | "cli_auth_credentials_store"
            | "forced_login_method"
            | "forced_chatgpt_workspace_id"
            | "openai_api_key"
            | "api_key"
            | "bearer_token"
            | "experimental_bearer_token"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "auth_token"
            | "tokens"
    )
}

fn validate_refresh_endpoint(endpoint: &str, client_id: &str) -> Result<()> {
    if client_id.trim().is_empty() || client_id.contains(['\r', '\n', '\0']) {
        bail!("invalid OAuth client id for isolated Codex refresh");
    }
    if endpoint == OFFICIAL_REFRESH_ENDPOINT {
        return Ok(());
    }
    if is_loopback_http_endpoint(endpoint) {
        return Ok(());
    }
    bail!("isolated Codex refresh endpoint must be the official OpenAI HTTPS endpoint (loopback HTTP is test-only)");
}

fn is_loopback_http_endpoint(endpoint: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(endpoint) else {
        return false;
    };
    if url.scheme() != "http" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    matches!(
        url.host_str(),
        Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
    )
}

fn ensure_secure_refresh_storage(crypto: &dyn CryptoProvider) -> Result<()> {
    let probe = b"agent-switch isolated refresh storage probe";
    let encrypted = crypto.encrypt(probe).context(
        "无法使用加密凭据库：请检查系统凭据库，或显式配置 AGS_CRYPTO_PROVIDER=env 与 AGS_KEY",
    )?;
    if classify_snapshot(&encrypted) != SnapshotFrame::AesV1
        || !matches!(snapshot_aes_scheme(&encrypted), Some(1) | Some(2))
    {
        bail!("凭据存储未启用 AES-256-GCM，无法安全写回刷新后的令牌");
    }
    let decrypted = crypto
        .decrypt(&encrypted)
        .context("无法验证加密凭据库的读写可用性")?;
    if decrypted != probe {
        bail!("加密凭据库自检失败，无法安全写回刷新后的令牌");
    }
    Ok(())
}

struct RefreshFileLock {
    file: File,
}

impl RefreshFileLock {
    async fn acquire(store: &Store, key: &str) -> Result<Self> {
        let lock_dir = store.dir().join("refresh-locks");
        let lock_path = lock_dir.join(format!(
            "{}.lock",
            hex::encode(&Sha256::digest(key.as_bytes())[..16])
        ));
        let file = tokio::task::spawn_blocking(move || -> Result<File> {
            fs::create_dir_all(&lock_dir)
                .with_context(|| format!("无法创建刷新锁目录: {}", lock_dir.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&lock_dir, fs::Permissions::from_mode(0o700))
                    .with_context(|| format!("无法设置刷新锁目录权限: {}", lock_dir.display()))?;
            }
            let mut options = OpenOptions::new();
            options.read(true).write(true).create(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
                options.custom_flags(libc::O_NOFOLLOW);
            }
            let file = options
                .open(&lock_path)
                .with_context(|| format!("无法打开账号刷新锁: {}", lock_path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .with_context(|| format!("无法设置刷新锁权限: {}", lock_path.display()))?;
            }
            file.lock()
                .with_context(|| format!("无法获取账号刷新锁: {}", lock_path.display()))?;
            Ok(file)
        })
        .await
        .map_err(|error| anyhow!("刷新锁任务失败: {error}"))??;
        Ok(Self { file })
    }
}

impl Drop for RefreshFileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[derive(Deserialize)]
struct OAuthRefreshResponse {
    access_token: Option<String>,
    refresh_token: Option<String>,
    id_token: Option<String>,
    token_type: Option<String>,
    expires_in: Option<u64>,
}

struct RefreshCoordinator<'a> {
    store: Store,
    crypto: &'a dyn CryptoProvider,
    account: Account,
    endpoint: String,
    client_id: String,
    identity: CodexIdentity,
    state: AsyncMutex<CredentialSnapshot>,
    refresh_gate: AsyncMutex<()>,
}

impl<'a> RefreshCoordinator<'a> {
    fn new(
        store: Store,
        crypto: &'a dyn CryptoProvider,
        account: &Account,
        snapshot: CredentialSnapshot,
        endpoint: String,
        client_id: String,
    ) -> Result<Self> {
        validate_refresh_endpoint(&endpoint, &client_id)?;
        let identity = snapshot.identity.clone();
        Ok(Self {
            store,
            crypto,
            account: account.clone(),
            endpoint,
            client_id,
            identity,
            state: AsyncMutex::new(snapshot),
            refresh_gate: AsyncMutex::new(()),
        })
    }

    fn identity(&self) -> &CodexIdentity {
        &self.identity
    }

    fn lock_key(&self) -> String {
        format!("{}\n{}", self.identity.account_id, self.identity.user_id)
    }

    async fn login_params(&self) -> Value {
        self.state.lock().await.login_params()
    }

    async fn refresh(&self, params: &Value) -> Result<Value> {
        validate_refresh_request(params, &self.identity)?;
        // 先记录发起刷新时看到的 access token，再串行化同账号刷新。
        // 若另一个所有者已在本进程或另一进程完成刷新，等待者会看到磁盘上的
        // 新 token 并直接采用，避免重复消耗 refresh token。
        let observed_access_token = self.state.lock().await.access_token.clone();
        let _refresh_gate = self.refresh_gate.lock().await;
        let _file_guard = RefreshFileLock::acquire(&self.store, &self.lock_key()).await?;

        let raw = self
            .store
            .read_account(&self.account.key, self.crypto)
            .context("无法读取待刷新账号的加密凭据")?;
        let stored = CredentialSnapshot::parse(&raw, Some(&self.account))
            .context("待刷新账号的凭据格式无效，请重新登录")?;
        self.identity.ensure_same_principal(&stored.identity)?;

        if stored.access_token != observed_access_token {
            let mut state = self.state.lock().await;
            *state = stored;
            return Ok(state.refresh_result());
        }

        ensure_secure_refresh_storage(self.crypto)
            .context("刷新令牌前无法确认加密凭据存储可用；未发送 refresh token")?;
        let refresh_token = stored.refresh_token.clone().ok_or_else(|| {
            anyhow!(
                "saved Codex account has no refresh token; re-login required with `ags codex add`"
            )
        })?;

        let response = request_oauth_refresh(
            &self.endpoint,
            &self.client_id,
            &refresh_token,
            &stored.access_token,
        )
        .await?;
        let (next, raw_next) = build_refreshed_snapshot(&self.account, &stored, response)?;

        if let Err(error) = self
            .store
            .write_account(&self.account.key, &raw_next, self.crypto)
        {
            return Err(error.context("刷新后的令牌无法写入加密凭据库；请重新登录并再次添加该账号"));
        }
        let on_disk = self
            .store
            .read_account(&self.account.key, self.crypto)
            .context("刷新后的令牌写入后校验失败；请重新登录")?;
        let on_disk_snapshot = CredentialSnapshot::parse(&on_disk, Some(&self.account))
            .context("刷新后的令牌写入后格式校验失败；请重新登录")?;
        let expected_raw: Value =
            serde_json::from_slice(&raw_next).context("刷新后的凭据基准序列化失败；请重新登录")?;
        let actual_raw: Value =
            serde_json::from_slice(&on_disk).context("刷新后的凭据落盘格式校验失败；请重新登录")?;
        if actual_raw != expected_raw || on_disk_snapshot.access_token != next.access_token {
            bail!("刷新后的令牌写入后校验不一致；请重新登录");
        }
        let mut state = self.state.lock().await;
        *state = next;
        Ok(state.refresh_result())
    }
}

fn validate_refresh_request(params: &Value, identity: &CodexIdentity) -> Result<()> {
    let reason = params.get("reason").and_then(Value::as_str);
    if reason != Some("unauthorized") {
        bail!("unsupported authentication refresh reason");
    }
    if let Some(previous) = params
        .get("previousAccountId")
        .filter(|value| !value.is_null())
    {
        if previous.as_str() != Some(identity.account_id.as_str()) {
            bail!("refresh requested for a different ChatGPT account/workspace");
        }
    }
    Ok(())
}

async fn request_oauth_refresh(
    endpoint: &str,
    client_id: &str,
    refresh_token: &str,
    previous_access_token: &str,
) -> Result<OAuthRefreshResponse> {
    let loopback = is_loopback_http_endpoint(endpoint);
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(REFRESH_TIMEOUT);
    if loopback {
        builder = builder.no_proxy();
    }
    let client = builder
        .build()
        .map_err(|_| anyhow!("无法初始化令牌刷新 HTTP 客户端"))?;
    // ChatGPT 刷新令牌端点使用 JSON（与 OAuth 授权码/gateway 的 form 编码不同）。
    let body = json!({
        "grant_type": "refresh_token",
        "client_id": client_id,
        "refresh_token": refresh_token,
        "refresh_reason": "unauthorized_recovery",
    });
    let response = client
        .post(endpoint)
        .header(reqwest::header::ACCEPT, "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|_| anyhow!("令牌刷新请求失败（网络或超时）"))?;
    let status = response.status();
    if !status.is_success() {
        if matches!(status.as_u16(), 400 | 401) {
            bail!("refresh token 已失效或被撤销，请重新登录（ags codex add）");
        }
        bail!(
            "令牌刷新端点返回 HTTP {}，请稍后重试或重新登录",
            status.as_u16()
        );
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_REFRESH_RESPONSE_BYTES as u64)
    {
        bail!("令牌刷新响应过大，已拒绝");
    }
    let mut response = response;
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow!("读取令牌刷新响应失败"))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_REFRESH_RESPONSE_BYTES {
            bail!("令牌刷新响应过大，已拒绝");
        }
        body.extend_from_slice(&chunk);
    }
    let parsed: OAuthRefreshResponse =
        serde_json::from_slice(&body).map_err(|_| anyhow!("令牌刷新响应格式无效，请重新登录"))?;

    if let Some(token_type) = parsed.token_type.as_deref() {
        if !token_type.eq_ignore_ascii_case("bearer") {
            bail!("令牌刷新响应返回了不支持的 token 类型");
        }
    }
    if parsed.expires_in == Some(0) {
        bail!("令牌刷新响应返回了无效的生命周期，请重新登录");
    }
    if let Some(access) = parsed.access_token.as_deref() {
        if access.trim() == previous_access_token {
            bail!("令牌刷新响应未返回新的 access token，请重新登录");
        }
    }
    Ok(parsed)
}

fn build_refreshed_snapshot(
    account: &Account,
    current: &CredentialSnapshot,
    response: OAuthRefreshResponse,
) -> Result<(CredentialSnapshot, Vec<u8>)> {
    let access_token = validate_token_text(response.access_token.as_deref(), "access_token")
        .context("令牌刷新响应缺少 access token")?;
    let refresh_token = response
        .refresh_token
        .as_deref()
        .map(|value| validate_token_text(Some(value), "refresh_token"))
        .transpose()?;
    let id_token = response
        .id_token
        .as_deref()
        .map(|value| validate_token_text(Some(value), "id_token"))
        .transpose()?;

    let access_identity = parse_jwt_identity(&access_token, "access_token")?;
    current.identity.ensure_same_principal(&CodexIdentity {
        account_id: access_identity.account_id.clone().unwrap_or_default(),
        user_id: access_identity.user_id.clone().unwrap_or_default(),
        email: access_identity.email.clone(),
        plan_type: access_identity.plan_type.clone(),
        fedramp: access_identity.fedramp,
    })?;
    if let Some(id_token) = id_token.as_deref() {
        let id_identity = parse_jwt_identity(id_token, "id_token")?;
        current.identity.ensure_same_principal(&CodexIdentity {
            account_id: id_identity.account_id.clone().unwrap_or_default(),
            user_id: id_identity.user_id.clone().unwrap_or_default(),
            email: id_identity.email.clone(),
            plan_type: id_identity.plan_type.clone(),
            fedramp: id_identity.fedramp,
        })?;
    }
    if access_token == current.access_token {
        bail!("令牌刷新未产生新的 access token，请重新登录");
    }

    let mut raw = current.raw.clone();
    let object = raw
        .as_object_mut()
        .ok_or_else(|| anyhow!("saved Codex credential snapshot must be a JSON object"))?;
    object.insert("auth_mode".to_string(), json!("chatgpt"));
    object.insert(
        "last_refresh".to_string(),
        json!(Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)),
    );
    let tokens = object
        .get_mut("tokens")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| anyhow!("saved Codex credential snapshot has no tokens object"))?;
    tokens.insert("access_token".to_string(), json!(access_token));
    if let Some(refresh_token) = refresh_token {
        tokens.insert("refresh_token".to_string(), json!(refresh_token));
    }
    if let Some(id_token) = id_token {
        tokens.insert("id_token".to_string(), json!(id_token));
    }
    if let Some(existing_account_id) = tokens.get("account_id").and_then(Value::as_str) {
        if !existing_account_id.is_empty() && existing_account_id != current.identity.account_id {
            bail!("saved Codex token account_id 与身份不一致；请重新登录");
        }
    } else {
        tokens.insert("account_id".to_string(), json!(current.identity.account_id));
    }
    if let Some(existing_owner) = tokens.get("login_owner_id").and_then(Value::as_str) {
        if !existing_owner.is_empty() && existing_owner != current.identity.user_id {
            bail!("saved Codex token login_owner_id 与身份不一致；请重新登录");
        }
    }

    let raw_next = serde_json::to_vec(&raw).map_err(|_| anyhow!("序列化刷新后的凭据失败"))?;
    let mut next = CredentialSnapshot::parse(&raw_next, Some(account))
        .context("刷新后的凭据格式校验失败，请重新登录")?;
    current.identity.ensure_same_principal(&next.identity)?;
    if next.identity.plan_type.is_none() {
        next.identity.plan_type = current.identity.plan_type.clone();
    }
    if next.identity.email.is_none() {
        next.identity.email = current.identity.email.clone();
    }
    if next.access_token != access_token {
        bail!("刷新后的凭据校验不一致，请重新登录");
    }
    Ok((next, raw_next))
}

fn secret_child_env(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("AGS_")
        || upper.starts_with("OPENAI_")
        || upper == "AGY_KEYRING_DATA"
        || upper == "CODEX_AUTH_PATH"
        || upper == "RUST_LOG"
        || (upper.starts_with("CODEX_") && upper != "CODEX_CA_CERTIFICATE" && upper != "CODEX_HOME")
}

fn build_codex_command(options: &CodexRunOptions) -> Command {
    build_codex_command_with_env(options, env::vars_os())
}

fn build_codex_command_with_env(
    options: &CodexRunOptions,
    inherited_env: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Command {
    let mut command = Command::new(&options.codex_executable);
    for key in [
        "AGS_HOME",
        "AGS_KEY",
        "AGS_CRYPTO_PROVIDER",
        "AGY_KEYRING_DATA",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OPENAI_ACCESS_TOKEN",
        "CODEX_API_KEY",
        "CODEX_ACCESS_TOKEN",
        "CODEX_REFRESH_TOKEN",
        "CODEX_AUTH_PATH",
        "RUST_LOG",
    ] {
        command.env_remove(key);
    }
    for (key, _) in inherited_env {
        let name = key.to_string_lossy();
        if secret_child_env(&name) {
            command.env_remove(&key);
        }
    }
    command
        .env("CODEX_HOME", &options.codex_home)
        .env("CODEX_INTERNAL_APP_SERVER_REMOTE_CONTROL_DISABLED", "1")
        .current_dir(&options.working_dir);
    command
}

fn parse_version(value: &str) -> Option<(u64, u64, u64)> {
    let core = value.split_once('-').map_or(value, |(core, _)| core);
    let mut parts = core.split('.');
    let version = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(version)
}

async fn check_codex_version(options: &CodexRunOptions) -> Result<(u64, u64, u64)> {
    let mut command = build_codex_command(options);
    command.arg("--version");
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output = timeout(VERSION_TIMEOUT, command.output())
        .await
        .map_err(|_| anyhow!("Codex version check timed out"))?
        .map_err(|_| anyhow!("cannot execute Codex; check PATH or install codex-cli"))?;
    if !output.status.success() {
        bail!("Codex version check failed");
    }
    let text = std::str::from_utf8(&output.stdout)
        .map_err(|_| anyhow!("Codex reported an invalid version"))?
        .trim();
    let detected = text.strip_prefix("codex-cli ").unwrap_or(text);
    let detected = detected.split_whitespace().next().unwrap_or(detected);
    let actual = parse_version(detected)
        .ok_or_else(|| anyhow!("Codex reported an invalid version: {detected}"))?;
    if actual < MIN_SUPPORTED_CODEX_VERSION {
        bail!(
            "unsupported Codex version; ags codex run requires codex-cli {}.{}.{} or newer (detected {})",
            MIN_SUPPORTED_CODEX_VERSION.0,
            MIN_SUPPORTED_CODEX_VERSION.1,
            MIN_SUPPORTED_CODEX_VERSION.2,
            detected
        );
    }
    Ok(actual)
}

fn validate_workspace_selection(value: &Value, expected_account_id: &str) -> Result<()> {
    if value.is_null() {
        return Ok(());
    }
    let allowed = match value {
        Value::String(workspace) => vec![workspace.as_str()],
        Value::Array(values) => {
            let mut workspaces = Vec::with_capacity(values.len());
            for value in values {
                let Some(workspace) = value.as_str() else {
                    bail!("forced_chatgpt_workspace_id 配置格式无效");
                };
                workspaces.push(workspace);
            }
            workspaces
        }
        _ => bail!("forced_chatgpt_workspace_id 配置格式无效"),
    };
    if allowed.iter().any(|workspace| workspace.is_empty()) {
        bail!("forced_chatgpt_workspace_id 配置包含空工作区");
    }
    if !allowed.contains(&expected_account_id) {
        bail!(
            "forced_chatgpt_workspace_id 与所选账号的个人/Team 工作区不匹配；请使用匹配的 profile 或更新配置"
        );
    }
    Ok(())
}

fn validate_config(config: &Value, expected_account_id: &str) -> Result<()> {
    if !config.is_object() {
        bail!("missing effective Codex configuration");
    }
    if !config["model_provider"].is_null() && config["model_provider"] != "openai" {
        bail!("unsupported model_provider for isolated ChatGPT session");
    }
    if config["cli_auth_credentials_store"] != "ephemeral" {
        bail!("isolated Codex session requires cli_auth_credentials_store=\"ephemeral\"");
    }
    // 自定义 provider 定义本身不危险；只拒绝覆盖内置 openai provider。
    // profile / thread 中仍由 changes_auth_routing 阻止实际切换到其他 provider。
    if !config["model_providers"]["openai"].is_null() {
        bail!("isolated Codex session does not allow overriding model_providers.openai");
    }
    if !matches!(
        config["chatgpt_base_url"].as_str(),
        Some("https://chatgpt.com/backend-api") | Some("https://chatgpt.com/backend-api/")
    ) {
        bail!("isolated Codex session requires the official OpenAI ChatGPT backend");
    }
    if !matches!(
        config["openai_base_url"].as_str(),
        None | Some("https://api.openai.com/v1") | Some("https://api.openai.com/v1/")
    ) {
        bail!("isolated Codex session requires the official OpenAI API base URL");
    }
    if !matches!(
        config["forced_login_method"].as_str(),
        None | Some("chatgpt")
    ) {
        bail!("isolated Codex session requires ChatGPT login");
    }
    validate_workspace_selection(&config["forced_chatgpt_workspace_id"], expected_account_id)?;
    Ok(())
}

struct Rpc {
    child: Option<Child>,
    process_group: Option<u32>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
    incoming: mpsc::Receiver<Result<Value>>,
    reader: JoinHandle<()>,
    pending: VecDeque<Value>,
    sequence: u64,
}

impl Rpc {
    fn spawn(mut command: Command) -> Result<Self> {
        #[cfg(unix)]
        command.process_group(0);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = command
            .spawn()
            .map_err(|_| anyhow!("cannot start Codex app-server"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("missing Codex app-server stdout"))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("missing Codex app-server stdin"))?;
        Ok(Self::connect(
            Some(child),
            Box::new(stdout),
            Box::new(stdin),
        ))
    }

    fn connect(
        child: Option<Child>,
        reader: Box<dyn AsyncRead + Unpin + Send>,
        writer: Box<dyn AsyncWrite + Unpin + Send>,
    ) -> Self {
        let (sender, incoming) = mpsc::channel(MAX_PENDING);
        let reader = tokio::spawn(async move {
            let mut reader = BufReader::new(reader);
            loop {
                let frame = read_frame(&mut reader).await;
                let failed = frame.is_err();
                if sender.send(frame).await.is_err() || failed {
                    break;
                }
            }
        });
        Self {
            process_group: child.as_ref().and_then(Child::id),
            child,
            writer,
            incoming,
            reader,
            pending: VecDeque::new(),
            sequence: 0,
        }
    }

    #[cfg(test)]
    fn test_connection(stream: tokio::io::DuplexStream) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self::connect(None, Box::new(reader), Box::new(writer))
    }

    fn next_id(&mut self) -> Value {
        self.sequence += 1;
        json!(format!("ags-{}", self.sequence))
    }

    async fn send(&mut self, value: Value) -> Result<()> {
        let mut bytes =
            serde_json::to_vec(&value).map_err(|_| anyhow!("cannot encode app-server message"))?;
        if bytes.len() > MAX_FRAME {
            bail!("app-server message exceeds size limit");
        }
        bytes.push(b'\n');
        timeout(RPC_TIMEOUT, async {
            self.writer.write_all(&bytes).await?;
            self.writer.flush().await
        })
        .await
        .map_err(|_| anyhow!("app-server write timed out"))?
        .map_err(|_| anyhow!("app-server write failed"))
    }

    async fn recv(&mut self) -> Result<Value> {
        if let Some(value) = self.pending.pop_front() {
            return Ok(value);
        }
        self.recv_live().await
    }

    async fn recv_live(&mut self) -> Result<Value> {
        self.incoming
            .recv()
            .await
            .ok_or_else(|| anyhow!("app-server disconnected"))?
    }

    fn defer(&mut self, frame: Value) -> Result<()> {
        if self.pending.len() >= MAX_PENDING {
            bail!("too many buffered app-server messages");
        }
        self.pending.push_back(frame);
        Ok(())
    }

    async fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id();
        self.send(json!({"id":id,"method":method,"params":params}))
            .await?;
        timeout(RPC_TIMEOUT, async {
            loop {
                let frame = self.recv_live().await?;
                if frame.get("method").is_none() && frame.get("id") == Some(&id) {
                    if frame.get("error").is_some() {
                        bail!("app-server request failed");
                    }
                    return frame
                        .get("result")
                        .cloned()
                        .ok_or_else(|| anyhow!("invalid app-server response"));
                }
                self.defer(frame)?;
            }
        })
        .await
        .map_err(|_| anyhow!("app-server request timed out"))?
    }

    async fn initialize(&mut self, params: Value) -> Result<Value> {
        let result = self.request("initialize", params).await?;
        self.send(json!({"method":"initialized"})).await?;
        Ok(result)
    }

    fn try_wait_exit(&mut self) -> Result<Option<String>> {
        let Some(child) = self.child.as_mut() else {
            return Ok(Some("already stopped".to_string()));
        };
        let Some(status) = child
            .try_wait()
            .context("无法检查 Codex app-server 运行状态")?
        else {
            return Ok(None);
        };
        #[cfg(unix)]
        if let Some(pid) = self.process_group {
            let _ = signal_group(pid, libc::SIGKILL);
        }
        self.process_group = None;
        self.child = None;
        Ok(Some(status.to_string()))
    }

    async fn shutdown(&mut self) -> Result<()> {
        self.reader.abort();
        if let Some(child) = self.child.as_mut() {
            let running = matches!(child.try_wait(), Ok(None));
            if running {
                #[cfg(unix)]
                if let Some(pid) = self.process_group {
                    let _ = signal_group(pid, libc::SIGTERM);
                }
                match timeout(SHUTDOWN_TIMEOUT, child.wait()).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(error)) => return Err(anyhow!("app-server shutdown failed: {error}")),
                    Err(_) => {
                        #[cfg(unix)]
                        if let Some(pid) = self.process_group {
                            let _ = signal_group(pid, libc::SIGKILL);
                        }
                        let _ = child.kill().await;
                        timeout(SHUTDOWN_TIMEOUT, child.wait())
                            .await
                            .map_err(|_| anyhow!("app-server shutdown timed out"))?
                            .map_err(|error| anyhow!("app-server shutdown failed: {error}"))?;
                    }
                }
            }
        }
        self.process_group = None;
        self.child = None;
        Ok(())
    }
}

impl Drop for Rpc {
    fn drop(&mut self) {
        self.reader.abort();
        #[cfg(unix)]
        if let Some(pid) = self.process_group {
            if let Some(child) = self.child.as_mut() {
                if matches!(child.try_wait(), Ok(None)) {
                    let _ = signal_group(pid, libc::SIGKILL);
                }
            } else {
                let _ = signal_group(pid, libc::SIGKILL);
            }
        }
    }
}

async fn read_frame(reader: &mut BufReader<Box<dyn AsyncRead + Unpin + Send>>) -> Result<Value> {
    let mut bytes = Vec::new();
    loop {
        let chunk = reader
            .fill_buf()
            .await
            .map_err(|_| anyhow!("app-server read failed"))?;
        if chunk.is_empty() {
            bail!("app-server disconnected");
        }
        let newline = chunk.iter().position(|byte| *byte == b'\n');
        let payload_len = newline.unwrap_or(chunk.len());
        let consumed = payload_len + usize::from(newline.is_some());
        if bytes.len().saturating_add(consumed) > MAX_FRAME {
            bail!("app-server message exceeds size limit");
        }
        bytes.extend_from_slice(&chunk[..payload_len]);
        reader.consume(consumed);
        if newline.is_some() {
            return serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid app-server JSON"));
        }
    }
}

#[cfg(unix)]
fn signal_group(pid: u32, signal: i32) -> std::io::Result<()> {
    let result = unsafe { libc::kill(-(pid as i32), signal) };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(unix)]
struct PrivateSocket {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

#[cfg(unix)]
impl PrivateSocket {
    fn create(parent: Option<&Path>) -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;

        let base = match parent {
            Some(parent) => parent.to_path_buf(),
            None => {
                let default = env::temp_dir();
                if default.as_os_str().len() <= 40 {
                    default
                } else {
                    PathBuf::from("/tmp")
                }
            }
        };
        fs::create_dir_all(&base)
            .with_context(|| format!("无法创建本地 IPC 临时目录: {}", base.display()))?;
        let dir = tempfile::Builder::new()
            .prefix("ags-cx-")
            .tempdir_in(&base)
            .with_context(|| format!("无法创建隔离 IPC 目录: {}", base.display()))?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))
            .context("无法设置隔离 IPC 目录权限")?;
        let path = dir.path().join("s");
        if path.as_os_str().as_encoded_bytes().len() >= 104 {
            bail!(
                "本地 Unix socket 路径过长（需小于 104 字节）：{}",
                path.display()
            );
        }
        Ok(Self { _dir: dir, path })
    }
}

#[cfg(unix)]
type UiSocket = tokio_tungstenite::WebSocketStream<tokio::net::UnixStream>;

#[cfg(unix)]
fn build_coding_command(options: &CodexRunOptions) -> Command {
    coding_command_from_base(build_codex_command(options))
}

#[cfg(unix)]
fn coding_command_from_base(mut command: Command) -> Command {
    // `-p/--profile` 只允许用于 TUI 等 runtime 命令，0.179/0.180 的
    // `app-server` 会直接拒绝它；profile 由 TUI 在本地加载，并通过
    // thread/start、thread/resume、thread/fork 的参数传给 app-server。
    command.args(["-c", "cli_auth_credentials_store=\"ephemeral\""]);
    // 0.179 与 0.180 均支持该功能及配置项；显式开启，避免跨账号恢复线程。
    command.args(["-c", "features.cli_resume_account_check=true"]);
    command.args(["app-server", "--stdio"]);
    command
}

#[cfg(unix)]
fn build_tui_command(options: &CodexRunOptions, socket: &Path, codex_args: &[String]) -> Command {
    tui_command_from_base(build_codex_command(options), socket, codex_args)
}

#[cfg(unix)]
fn tui_command_from_base(mut command: Command, socket: &Path, codex_args: &[String]) -> Command {
    command
        .args(["-c", "cli_auth_credentials_store=\"ephemeral\"", "--remote"])
        .arg(format!("unix://{}", socket.display()));
    command.args(codex_args);
    command
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    command
}

#[cfg(unix)]
async fn read_ui(socket: &mut UiSocket) -> Result<Option<Value>> {
    loop {
        match socket.next().await {
            Some(Ok(Message::Text(text))) => {
                let value: Value =
                    serde_json::from_str(&text).map_err(|_| anyhow!("invalid Codex TUI JSON"))?;
                if !value.is_object() {
                    bail!("invalid Codex TUI RPC message");
                }
                return Ok(Some(value));
            }
            Some(Ok(Message::Close(_))) | None => return Ok(None),
            Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {}
            _ => bail!("Codex TUI IPC read failed"),
        }
    }
}

#[cfg(unix)]
async fn write_ui(socket: &mut UiSocket, value: Value) -> Result<()> {
    let text = value.to_string();
    if text.len() > MAX_FRAME {
        bail!("Codex TUI message exceeds size limit");
    }
    timeout(RPC_TIMEOUT, socket.send(Message::Text(text.into())))
        .await
        .map_err(|_| anyhow!("Codex TUI IPC write timed out"))?
        .map_err(|_| anyhow!("Codex TUI IPC write failed"))
}

#[cfg(unix)]
fn rpc_error(id: Value, message: &str) -> Value {
    json!({"id": id, "error": {"code": -32000, "message": message}})
}

#[cfg(unix)]
fn request_id(frame: &Value) -> Result<Value> {
    let id = frame
        .get("id")
        .ok_or_else(|| anyhow!("missing RPC request ID"))?;
    if !id.is_string() && !id.is_i64() && !id.is_u64() {
        bail!("invalid RPC request ID");
    }
    Ok(id.clone())
}

#[cfg(unix)]
fn id_key(id: &Value) -> String {
    id.to_string()
}

#[cfg(any(unix, test))]
fn blocked_client_method(method: &str) -> Option<&'static str> {
    if method == "thread/attachmentOwner/list" {
        return Some("隔离会话不能查询全库附件归属，以免暴露其他账号的历史线程");
    }
    if matches!(
        method,
        "loginAccount"
            | "getAuthStatus"
            | "account/chatgptAuthTokens/refresh"
            | "initialize"
            | "account/workspace/switch"
            | "account/workspace/switch/start"
    ) || method.starts_with("account/login/")
        || method.starts_with("account/bedrock/")
        || method.starts_with("account/gcp/")
        || method.starts_with("account/gatewayOAuth/")
    {
        return Some("认证由 ags codex run 管理；如需切换账号请退出并运行 ags codex run <账号>");
    }
    if method == "account/logout" {
        return Some("隔离会话不会注销已保存账号；请退出后使用 ags codex switch 或 ags codex rm");
    }
    if method.starts_with("accountSession/") {
        return Some("隔离会话禁止添加、列出或切换其他 ChatGPT 账号会话");
    }
    if method.starts_with("account/workspace/") {
        return Some("隔离会话禁止切换所选 ChatGPT 工作区或认证路由");
    }
    None
}

#[cfg(any(unix, test))]
fn frame_requests_foreign_history(frame: &Value) -> bool {
    if frame.get("method").and_then(Value::as_str) != Some("thread/start") {
        return false;
    }
    let params = &frame["params"];
    params.get("history").is_some_and(|value| !value.is_null())
        || params
            .get("path")
            .is_some_and(|value| !value.is_null() && value.as_str() != Some(""))
        || params
            .get("historyMode")
            .is_some_and(|value| value.as_str() == Some("resume"))
}

#[cfg(any(unix, test))]
fn request_thread_id(frame: &Value) -> Option<&str> {
    let params = frame.get("params")?;
    ["threadId", "thread_id", "conversationId", "conversation_id"]
        .into_iter()
        .find_map(|key| params.get(key).and_then(Value::as_str))
        .filter(|value| !value.is_empty())
}

#[cfg(any(unix, test))]
fn changes_auth_routing(method: &str, params: &Value) -> bool {
    match method {
        "modelProvider/config/write"
        | "modelProvider/default/set"
        | "externalAgentConfig/import" => true,
        "config/value/write" => sensitive_key(params["keyPath"].as_str().unwrap_or("")),
        "config/batchWrite" => params["edits"].as_array().is_some_and(|edits| {
            edits
                .iter()
                .any(|edit| sensitive_key(edit["keyPath"].as_str().unwrap_or("")))
        }),
        "thread/start" | "thread/resume" | "thread/fork" => {
            (!params["modelProvider"].is_null() && params["modelProvider"] != "openai")
                || params["config"]
                    .as_object()
                    .is_some_and(|config| config.keys().any(|key| sensitive_key(key)))
        }
        _ => false,
    }
}

#[cfg(any(unix, test))]
fn force_current_account_only(method: &str, frame: &mut Value) -> bool {
    if !matches!(
        method,
        "thread/list" | "thread/search" | "thread/search/stream"
    ) {
        return true;
    }
    match frame.get_mut("params") {
        Some(Value::Object(params)) => {
            params.insert("currentAccountOnly".to_string(), json!(true));
            true
        }
        Some(Value::Null) | None => {
            frame["params"] = json!({"currentAccountOnly": true});
            true
        }
        _ => false,
    }
}

#[cfg(unix)]
async fn private_request(
    coding: &mut Rpc,
    coordinator: &RefreshCoordinator<'_>,
    method: &str,
    params: Value,
) -> Result<Option<Value>> {
    let id = coding.next_id();
    coding
        .send(json!({"id": id, "method": method, "params": params}))
        .await?;
    timeout(RPC_TIMEOUT, async {
        loop {
            let frame = coding.recv_live().await?;
            if frame.get("method").and_then(Value::as_str)
                == Some("account/chatgptAuthTokens/refresh")
            {
                handle_refresh_request(coding, coordinator, frame).await?;
                continue;
            }
            if frame.get("method").is_none() && frame.get("id") == Some(&id) {
                if frame.get("error").is_some() {
                    return Ok(None);
                }
                return frame
                    .get("result")
                    .cloned()
                    .map(Some)
                    .ok_or_else(|| anyhow!("invalid private app-server response"));
            }
            coding.defer(frame)?;
        }
    })
    .await
    .map_err(|_| anyhow!("private app-server request timed out"))?
}

#[cfg(unix)]
async fn thread_config_supported(
    coding: &mut Rpc,
    coordinator: &RefreshCoordinator<'_>,
    method: &str,
    params: &Value,
) -> Result<bool> {
    let stored_thread;
    let cwd = if matches!(method, "thread/resume" | "thread/fork") {
        if params["path"].as_str().is_some_and(|path| !path.is_empty())
            || params.get("history").is_some_and(|value| !value.is_null())
        {
            return Ok(false);
        }
        let Some(thread_id) = params["threadId"].as_str() else {
            return Ok(false);
        };
        stored_thread = match read_accessible_thread(coding, coordinator, thread_id).await? {
            Some(thread) => thread,
            None => return Ok(false),
        };
        params["cwd"]
            .as_str()
            .or_else(|| stored_thread["cwd"].as_str())
    } else {
        params["cwd"].as_str()
    };
    let Some(cwd) = cwd else {
        return Ok(method == "thread/start");
    };
    let Some(config) = private_request(
        coding,
        coordinator,
        "config/read",
        json!({"includeLayers": false, "cwd": cwd}),
    )
    .await?
    else {
        return Ok(false);
    };
    Ok(validate_config(&config["config"], &coordinator.identity().account_id).is_ok())
}

#[cfg(unix)]
async fn read_accessible_thread(
    coding: &mut Rpc,
    coordinator: &RefreshCoordinator<'_>,
    thread_id: &str,
) -> Result<Option<Value>> {
    let Some(stored) = private_request(
        coding,
        coordinator,
        "thread/read",
        json!({"threadId": thread_id, "includeTurns": false}),
    )
    .await?
    else {
        return Ok(None);
    };
    let thread = stored["thread"].clone();
    if thread["modelProvider"].as_str() != Some("openai")
        || !thread_owner_allowed(&thread, coordinator.identity())
    {
        return Ok(None);
    }
    Ok(Some(thread))
}

/// 验证待恢复/fork 的线程属于当前账号。
///
/// Codex 的 `cli_resume_account_check` 只覆盖带 creator 标记的 resume，且依赖客户端名；
/// 这里直接检查 thread/read 返回的 rollout 元数据，对 fork 与旧无标记线程默认显式拒绝。
#[cfg(unix)]
fn thread_owner_allowed(thread: &Value, identity: &CodexIdentity) -> bool {
    const MAX_ROLLOUT_META_BYTES: u64 = 1024 * 1024;
    let Some(path) = thread["path"].as_str().filter(|path| !path.is_empty()) else {
        // 未落盘的 ephemeral 线程只可能由当前 app-server 的本次账号会话创建。
        return thread["ephemeral"].as_bool() == Some(true);
    };
    let Ok(file) = File::open(path) else {
        return false;
    };
    use std::io::{BufRead, Read};
    let mut reader = std::io::BufReader::new(file).take(MAX_ROLLOUT_META_BYTES);
    let mut first_line = Vec::new();
    if reader.read_until(b'\n', &mut first_line).is_err() || first_line.is_empty() {
        return false;
    }
    if first_line.len() as u64 == MAX_ROLLOUT_META_BYTES && !first_line.ends_with(b"\n") {
        return false;
    }
    let Ok(line) = serde_json::from_slice::<Value>(&first_line) else {
        return false;
    };
    if line["type"].as_str() != Some("session_meta") {
        return false;
    }
    let payload = &line["payload"];
    let Some(creator_user) = payload["creator_user_id"]
        .as_str()
        .filter(|value| !value.is_empty())
    else {
        return false;
    };
    let Some(creator_account) = payload["creator_account_id"]
        .as_str()
        .filter(|value| !value.is_empty())
    else {
        return false;
    };
    // user id 与 workspace/account id 缺一不可；归属标记不完整的历史线程不会恢复。
    creator_user == identity.user_id && creator_account == identity.account_id
}

#[cfg(unix)]
async fn handle_refresh_request(
    coding: &mut Rpc,
    coordinator: &RefreshCoordinator<'_>,
    frame: Value,
) -> Result<()> {
    let id = request_id(&frame)?;
    let result = timeout(REFRESH_DEADLINE, coordinator.refresh(&frame["params"]))
        .await
        .map_err(|_| anyhow!("令牌刷新超时；请重新登录并重新添加该账号"))
        .and_then(|result| result);
    match result {
        Ok(result) => {
            coding.send(json!({"id": id, "result": result})).await?;
            Ok(())
        }
        Err(error) => {
            // 刷新失败必须明确要求重新登录；不得把底层响应体或令牌回传给 UI。
            let _ = coding
                .send(rpc_error(
                    id,
                    "token refresh failed; re-login required with `ags codex add`",
                ))
                .await;
            Err(error.context("Codex 刷新凭据失败，请重新登录并重新添加该账号"))
        }
    }
}

#[cfg(unix)]
async fn initialize_coding(
    coding: &mut Rpc,
    coordinator: &RefreshCoordinator<'_>,
    working_dir: &Path,
    mut params: Value,
) -> Result<Value> {
    if !params.is_object() {
        bail!("invalid Codex TUI initialize params");
    }
    if params.get("capabilities").is_none_or(Value::is_null) {
        params["capabilities"] = json!({});
    }
    if !params["capabilities"].is_object() {
        bail!("invalid Codex TUI capabilities");
    }
    params["capabilities"]["experimentalApi"] = json!(true);
    let initialized = coding.initialize(params).await?;
    let config = coding
        .request(
            "config/read",
            json!({"includeLayers": false, "cwd": working_dir}),
        )
        .await?;
    validate_config(&config["config"], &coordinator.identity().account_id)?;
    let login_params = coordinator.login_params().await;
    let login = coding.request("account/login/start", login_params).await?;
    if login["type"].as_str() != Some("chatgptAuthTokens") {
        bail!("Codex app-server did not accept isolated ChatGPT credentials");
    }
    let account = coding
        .request("account/read", json!({"refreshToken": false}))
        .await?;
    validate_actual_account(&account, coordinator.identity())?;
    Ok(initialized)
}

#[cfg(unix)]
fn validate_actual_account(response: &Value, expected: &CodexIdentity) -> Result<()> {
    let account = response
        .get("account")
        .filter(|value| !value.is_null())
        .ok_or_else(|| anyhow!("Codex app-server 未报告已登录账号"))?;
    if account["type"].as_str() != Some("chatgpt") {
        bail!("Codex app-server 实际登录账号不是 ChatGPT 账号");
    }
    if let Some(email) = account["email"].as_str().filter(|value| !value.is_empty()) {
        if let Some(expected_email) = expected.email.as_deref().filter(|value| !value.is_empty()) {
            if !email.eq_ignore_ascii_case(expected_email) {
                bail!("Codex app-server 实际登录邮箱与所选账号不一致");
            }
        }
    }
    if let Some(plan) = account["planType"]
        .as_str()
        .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("unknown"))
    {
        if let Some(expected_plan) = expected.plan_type.as_deref() {
            if !plans_equivalent(plan, expected_plan) {
                bail!("Codex app-server 实际登录计划与所选账号不一致");
            }
        }
    }
    if let Some(actual_user_id) = response
        .get("userId")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    {
        if actual_user_id != expected.user_id {
            bail!("Codex app-server 实际用户身份与所选账号不一致");
        }
    }
    if let Some(routing) = response.get("workspaceRouting") {
        if let Some(actual_account_id) = routing
            .get("chatgptAccountId")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            if actual_account_id != expected.account_id {
                bail!("Codex app-server 实际工作区身份与所选账号不一致");
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
struct PendingClientRequest {
    original_id: Value,
    method: String,
    thread_id: Option<String>,
}

#[cfg(unix)]
async fn run_bridge_loop(
    mut socket: UiSocket,
    coding: &mut Rpc,
    coordinator: &RefreshCoordinator<'_>,
) -> Result<()> {
    let mut client_requests: HashMap<String, PendingClientRequest> = HashMap::new();
    let mut server_requests: HashSet<String> = HashSet::new();
    let mut owned_threads: HashSet<String> = HashSet::new();
    loop {
        tokio::select! {
            frame = read_ui(&mut socket) => {
                let Some(mut frame) = frame? else { return Ok(()); };
                if let Some(method) = frame.get("method").and_then(Value::as_str).map(str::to_owned) {
                    if let Some(message) = blocked_client_method(&method) {
                        if frame.get("id").is_some() {
                            let id = request_id(&frame)?;
                            write_ui(&mut socket, rpc_error(id, message)).await?;
                        }
                        continue;
                    }
                    if changes_auth_routing(&method, &frame["params"]) {
                        if frame.get("id").is_some() {
                            let id = request_id(&frame)?;
                            write_ui(
                                &mut socket,
                                rpc_error(id, "隔离会话禁止修改认证或 Provider 路由；请在其他位置配置 profile/provider"),
                            ).await?;
                        }
                        continue;
                    }
                    if !force_current_account_only(&method, &mut frame) {
                        if frame.get("id").is_some() {
                            let id = request_id(&frame)?;
                            write_ui(
                                &mut socket,
                                rpc_error(id, "thread list/search params must be an object"),
                            )
                            .await?;
                        }
                        continue;
                    }
                    if frame_requests_foreign_history(&frame) {
                        if frame.get("id").is_some() {
                            let id = request_id(&frame)?;
                            write_ui(
                                &mut socket,
                                rpc_error(
                                    id,
                                    "隔离会话禁止通过 history/path/historyMode 注入或恢复跨账号历史；请使用 thread/resume 或 thread/fork",
                                ),
                            )
                            .await?;
                        }
                        continue;
                    }
                    let requested_thread_id =
                        request_thread_id(&frame).map(str::to_owned);
                    if matches!(method.as_str(), "thread/start" | "thread/resume" | "thread/fork") {
                        if !thread_config_supported(coding, coordinator, &method, &frame["params"]).await? {
                            if frame.get("id").is_some() {
                                let id = request_id(&frame)?;
                                write_ui(
                                    &mut socket,
                                    rpc_error(
                                        id,
                                        "无法验证该 thread 属于所选账号，或 thread/profile/provider 配置不受支持；已拒绝恢复、fork 或启动（跨账号历史不会发送）",
                                    ),
                                ).await?;
                            }
                            continue;
                        }
                    } else if let Some(ref thread_id) = requested_thread_id {
                        if !owned_threads.contains(thread_id) {
                            if read_accessible_thread(coding, coordinator, thread_id).await?.is_none() {
                                if frame.get("id").is_some() {
                                    let id = request_id(&frame)?;
                                    write_ui(
                                        &mut socket,
                                        rpc_error(
                                            id,
                                            "无法验证该 thread 属于所选账号；已拒绝读取或操作跨账号历史",
                                        ),
                                    ).await?;
                                }
                                continue;
                            }
                            owned_threads.insert(thread_id.clone());
                        }
                    }
                    if frame.get("id").is_some() {
                        let original_id = request_id(&frame)?;
                        if client_requests
                            .values()
                            .any(|request| request.original_id == original_id)
                        {
                            bail!("duplicate Codex TUI request ID");
                        }
                        if client_requests.len() >= MAX_PENDING {
                            bail!("too many pending Codex TUI requests");
                        }
                        let upstream_id = coding.next_id();
                        client_requests.insert(
                            id_key(&upstream_id),
                            PendingClientRequest {
                                original_id,
                                method,
                                thread_id: requested_thread_id.clone(),
                            },
                        );
                        frame["id"] = upstream_id;
                    }
                    coding.send(frame).await?;
                } else {
                    let id = request_id(&frame)?;
                    let key = id_key(&id);
                    if server_requests.remove(&key) {
                        coding.send(frame).await?;
                    }
                    // 已解决或未知的 server request 响应安全忽略，不能仅因
                    // ID 与上游请求碰巧相同就转发给 app-server。
                }
            }
            frame = coding.recv() => {
                let mut frame = frame?;
                if let Some(method) = frame.get("method").and_then(Value::as_str).map(str::to_owned) {
                    if method == "account/chatgptAuthTokens/refresh" {
                        handle_refresh_request(coding, coordinator, frame).await?;
                        continue;
                    }
                    if frame.get("id").is_some() {
                        let id = request_id(&frame)?;
                        if server_requests.len() >= MAX_PENDING {
                            bail!("too many pending app-server requests");
                        }
                        if !server_requests.insert(id_key(&id)) {
                            bail!("duplicate app-server request ID");
                        }
                    }
                    if method == "serverRequest/resolved" {
                        if let Some(request_id) = frame["params"].get("requestId") {
                            server_requests.remove(&id_key(request_id));
                        }
                    }
                    write_ui(&mut socket, frame).await?;
                } else {
                    let id = request_id(&frame)?;
                    let pending = client_requests
                        .remove(&id_key(&id))
                        .ok_or_else(|| anyhow!("unknown app-server response ID"))?;
                    if frame.get("error").is_none()
                        && matches!(
                            pending.method.as_str(),
                            "thread/start" | "thread/resume" | "thread/fork" | "thread/read"
                        )
                    {
                        if let Some(thread_id) = frame
                            .pointer("/result/thread/id")
                            .and_then(Value::as_str)
                            .filter(|value| !value.is_empty())
                        {
                            owned_threads.insert(thread_id.to_string());
                        }
                        if let Some(requested) = pending.thread_id {
                            owned_threads.insert(requested);
                        }
                    }
                    frame["id"] = pending.original_id;
                    write_ui(&mut socket, frame).await?;
                }
            }
        }
    }
}

#[cfg(unix)]
async fn run_bridge(
    mut socket: UiSocket,
    coding: &mut Rpc,
    coordinator: &RefreshCoordinator<'_>,
    working_dir: &Path,
) -> Result<()> {
    let initialize = timeout(RPC_TIMEOUT, read_ui(&mut socket))
        .await
        .map_err(|_| anyhow!("Codex TUI initialization timed out"))??
        .ok_or_else(|| anyhow!("Codex TUI disconnected before initialize"))?;
    if initialize["method"].as_str() != Some("initialize") {
        bail!("expected Codex TUI initialize request");
    }
    let initialize_id = request_id(&initialize)?;
    let params = initialize
        .get("params")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let startup = initialize_coding(coding, coordinator, working_dir, params).await;
    let result = match startup {
        Ok(result) => result,
        Err(error) => {
            let _ = write_ui(
                &mut socket,
                rpc_error(
                    initialize_id,
                    "isolated Codex session initialization failed; check credentials and config",
                ),
            )
            .await;
            return Err(error.context("隔离 Codex 会话初始化失败"));
        }
    };
    write_ui(&mut socket, json!({"id": initialize_id, "result": result})).await?;
    let initialized = timeout(RPC_TIMEOUT, read_ui(&mut socket))
        .await
        .map_err(|_| anyhow!("Codex TUI initialization timed out"))??
        .ok_or_else(|| anyhow!("Codex TUI disconnected before initialized"))?;
    if initialized["method"].as_str() != Some("initialized") || initialized.get("id").is_some() {
        bail!("expected Codex TUI initialized notification");
    }
    run_bridge_loop(socket, coding, coordinator).await
}

#[cfg(unix)]
async fn wait_or_kill_tui(tui: &mut Child, force_kill: bool) -> Result<i32> {
    if force_kill {
        let _ = tui.kill().await;
    }
    match timeout(SHUTDOWN_TIMEOUT, tui.wait()).await {
        Ok(Ok(status)) => Ok(status.code().unwrap_or(1)),
        Ok(Err(error)) => Err(anyhow!("等待 Codex TUI 退出失败: {error}")),
        Err(_) => {
            let _ = tui.kill().await;
            let status = timeout(SHUTDOWN_TIMEOUT, tui.wait())
                .await
                .map_err(|_| anyhow!("Codex TUI 退出清理超时"))?
                .map_err(|error| anyhow!("等待 Codex TUI 退出失败: {error}"))?;
            Ok(status.code().unwrap_or(1))
        }
    }
}

#[cfg(unix)]
async fn run_isolated_bridge(
    _store: &Store,
    options: &CodexRunOptions,
    coordinator: &RefreshCoordinator<'_>,
    codex_args: &[String],
    _codex_version: (u64, u64, u64),
) -> Result<i32> {
    let private_socket = PrivateSocket::create(options.socket_parent.as_deref())?;
    let listener = tokio::net::UnixListener::bind(&private_socket.path).with_context(|| {
        format!(
            "无法创建 Codex 独立会话 Unix socket: {}",
            private_socket.path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&private_socket.path, fs::Permissions::from_mode(0o600))
            .context("无法设置隔离 Unix socket 权限")?;
    }

    let mut coding = Rpc::spawn(build_coding_command(options))?;
    let mut tui_command = build_tui_command(options, &private_socket.path, codex_args);
    let mut tui = tui_command
        .spawn()
        .map_err(|_| anyhow!("cannot start Codex TUI"))?;

    let deadline = tokio::time::Instant::now() + RPC_TIMEOUT;
    let accepted = loop {
        let coding_exit = match coding.try_wait_exit() {
            Ok(status) => status,
            Err(error) => {
                let _ = wait_or_kill_tui(&mut tui, true).await;
                let _ = coding.shutdown().await;
                return Err(error);
            }
        };
        if let Some(status) = coding_exit {
            let _ = wait_or_kill_tui(&mut tui, true).await;
            let _ = coding.shutdown().await;
            return Err(anyhow!(
                "Codex app-server 在 TUI 连接到隔离会话前退出（{status}）"
            ));
        }
        match tui.try_wait() {
            Ok(Some(status)) => {
                let _ = coding.shutdown().await;
                return Err(anyhow!(
                    "Codex TUI 在连接隔离会话前退出（{}）",
                    status
                        .code()
                        .map_or_else(|| status.to_string(), |code| format!("exit code {code}"))
                ));
            }
            Ok(None) => {}
            Err(error) => {
                let _ = wait_or_kill_tui(&mut tui, true).await;
                let _ = coding.shutdown().await;
                return Err(anyhow!("无法检查 Codex TUI 运行状态: {error}"));
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break Err(anyhow!("Codex TUI 未在限定时间内连接隔离会话"));
        }
        let wait = (deadline - now).min(Duration::from_millis(100));
        match timeout(wait, listener.accept()).await {
            Ok(result) => {
                break result.map_err(|error| anyhow!("Codex TUI IPC accept failed: {error}"))
            }
            Err(_) => continue,
        }
    };
    let stream = match accepted {
        Ok((stream, _)) => {
            drop(listener);
            stream
        }
        Err(error) => {
            let _ = wait_or_kill_tui(&mut tui, true).await;
            let _ = coding.shutdown().await;
            return Err(error);
        }
    };
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME))
        .max_write_buffer_size(MAX_FRAME * 2);
    let socket = match timeout(
        HANDSHAKE_TIMEOUT,
        tokio_tungstenite::accept_async_with_config(stream, Some(config)),
    )
    .await
    {
        Ok(Ok(socket)) => socket,
        Ok(Err(_)) => {
            let _ = wait_or_kill_tui(&mut tui, true).await;
            let _ = coding.shutdown().await;
            return Err(anyhow!("Codex TUI IPC WebSocket 握手失败"));
        }
        Err(_) => {
            let _ = wait_or_kill_tui(&mut tui, true).await;
            let _ = coding.shutdown().await;
            return Err(anyhow!("Codex TUI IPC WebSocket 握手超时"));
        }
    };

    let bridge_result = run_bridge(socket, &mut coding, coordinator, &options.working_dir).await;
    let tui_exit = wait_or_kill_tui(&mut tui, bridge_result.is_err()).await;
    let shutdown_result = coding.shutdown().await;
    match bridge_result {
        Err(error) => Err(error),
        Ok(()) => {
            shutdown_result?;
            tui_exit
        }
    }
}

#[cfg(not(unix))]
async fn run_isolated_bridge(
    _store: &Store,
    _options: &CodexRunOptions,
    _coordinator: &RefreshCoordinator<'_>,
    _codex_args: &[String],
    _codex_version: (u64, u64, u64),
) -> Result<i32> {
    bail!(
        "Codex 独立账号运行当前需要 Unix 域套接字（macOS/Linux）；Windows 尚未验证，不会回退到明文或全局切换"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::env::EnvCryptoProvider;
    use crate::vault::{Account, Store};
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, ReadBuf};

    fn synthetic_jwt_with_signature(
        account_id: &str,
        user_id: &str,
        email: &str,
        plan: &str,
        signature: &str,
    ) -> String {
        let payload = json!({
            "sub": user_id,
            "email": email,
            "https://api.openai.com/auth": {
                "chatgpt_account_id": account_id,
                "chatgpt_user_id": user_id,
                "chatgpt_plan_type": plan,
            }
        });
        format!(
            "e30.{}.{signature}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
        )
    }

    fn synthetic_jwt(account_id: &str, user_id: &str, email: &str, plan: &str) -> String {
        synthetic_jwt_with_signature(account_id, user_id, email, plan, "synthetic-signature")
    }

    fn synthetic_snapshot(
        account_id: &str,
        user_id: &str,
        email: &str,
        plan: &str,
        access_token: &str,
        refresh_token: &str,
    ) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "auth_mode": "chatgpt",
            "tokens": {
                "access_token": access_token,
                "refresh_token": refresh_token,
                "id_token": synthetic_jwt(account_id, user_id, email, plan),
                "account_id": account_id,
            }
        }))
        .unwrap()
    }

    fn synthetic_account(key: &str, email: &str) -> Account {
        Account {
            key: key.to_string(),
            alias: Some("synthetic".to_string()),
            email: email.to_string(),
            plan: Some("team".to_string()),
            mode: Some("oauth".to_string()),
            added_at: Utc::now(),
            updated_at: None,
        }
    }

    #[test]
    fn credential_snapshot_parses_team_identity_and_redacts_debug() {
        let account_id = "synthetic-team-account";
        let user_id = "synthetic-user";
        let email = "synthetic-team@example.invalid";
        let access = synthetic_jwt(account_id, user_id, email, "team");
        let refresh = "synthetic-refresh-secret";
        let snapshot = CredentialSnapshot::parse(
            &synthetic_snapshot(account_id, user_id, email, "team", &access, refresh),
            Some(&synthetic_account("codex:synthetic-user", email)),
        )
        .unwrap();

        assert_eq!(snapshot.identity.account_id, account_id);
        assert_eq!(snapshot.identity.user_id, user_id);
        assert!(snapshot.identity.same_principal(&snapshot.identity));
        assert_eq!(snapshot.identity.plan_type.as_deref(), Some("team"));
        let display = snapshot
            .identity
            .describe_for_display(&synthetic_account("codex:synthetic-user", email));
        assert!(display.contains("Team/Workspace"));
        assert!(display.contains(account_id));
        assert!(display.contains(email));
        assert!(!display.contains(&access));
        assert!(!display.contains(refresh));

        let debug = format!("{snapshot:?}");
        assert!(debug.contains("redacted"));
        assert!(!debug.contains(&access));
        assert!(!debug.contains(refresh));
    }

    #[test]
    fn registry_identity_mismatch_and_personal_identity_are_explicit() {
        let account_id = "synthetic-personal-account";
        let user_id = "synthetic-user";
        let email = "synthetic-personal@example.invalid";
        let access = synthetic_jwt(account_id, user_id, email, "plus");
        let snapshot = CredentialSnapshot::parse(
            &synthetic_snapshot(
                account_id,
                user_id,
                email,
                "plus",
                &access,
                "synthetic-refresh",
            ),
            None,
        )
        .unwrap();
        let display = snapshot
            .identity
            .describe_for_display(&synthetic_account("codex:synthetic-user", email));
        assert!(display.contains("Personal"));

        let wrong_account = synthetic_account("codex:synthetic-user", "different@example.invalid");
        let error = validate_registry_match(&wrong_account, &snapshot.identity).unwrap_err();
        assert!(error.to_string().contains("does not match registry"));
        assert!(!error.to_string().contains(&access));
    }

    #[test]
    fn challenge_args_reject_remote_auth_overrides_and_force_account_history_scope() {
        validate_codex_args(&[
            "-p".to_string(),
            "team".to_string(),
            "resume".to_string(),
            "--last".to_string(),
        ])
        .unwrap();
        assert_eq!(
            extract_profile_arg(&["--profile=team".to_string(), "resume".to_string(),])
                .unwrap()
                .as_deref(),
            Some("team")
        );

        for args in [
            vec!["--remote".to_string(), "unix:///tmp/other".to_string()],
            vec![
                "--remote-auth-token-env".to_string(),
                "OTHER_TOKEN".to_string(),
            ],
            vec![
                "-c".to_string(),
                "cli_auth_credentials_store=\"file\"".to_string(),
            ],
            vec![
                "--config".to_string(),
                "forced_chatgpt_workspace_id=\"other-workspace\"".to_string(),
            ],
            vec!["app-server".to_string()],
            vec!["login".to_string()],
            vec!["doctor".to_string()],
            vec!["update".to_string()],
            vec!["exec".to_string(), "synthetic prompt".to_string()],
            vec!["--cloud".to_string(), "synthetic prompt".to_string()],
        ] {
            assert!(
                validate_codex_args(&args).is_err(),
                "args should be rejected: {args:?}"
            );
        }
        validate_codex_args(&["fork".to_string(), "--last".to_string()]).unwrap();

        assert!(blocked_client_method("account/logout").is_some());
        assert!(blocked_client_method("accountSession/switch").is_some());
        assert!(blocked_client_method("account/login/start").is_some());
        assert!(blocked_client_method("thread/attachmentOwner/list").is_some());
        assert!(changes_auth_routing(
            "config/value/write",
            &json!({"keyPath": "model_provider"})
        ));
        assert!(changes_auth_routing(
            "thread/start",
            &json!({"modelProvider": "custom"})
        ));
        assert!(changes_auth_routing(
            "thread/start",
            &json!({"config": {"forced_login_method": "api"}})
        ));
        for method in [
            "modelProvider/config/write",
            "modelProvider/default/set",
            "externalAgentConfig/import",
        ] {
            assert!(changes_auth_routing(method, &json!({})));
        }
        for key in [
            "openai_api_key",
            "tokens.access_token",
            "model_providers.openai.base_url",
            "profiles.custom.model_provider",
        ] {
            assert!(changes_auth_routing(
                "config/value/write",
                &json!({"keyPath": key})
            ));
        }
        assert!(!changes_auth_routing(
            "thread/start",
            &json!({"model": "gpt-5", "modelProvider": "openai"})
        ));
        assert!(!changes_auth_routing(
            "config/value/write",
            &json!({"keyPath": "model_reasoning_effort", "value": "high"})
        ));

        for method in ["thread/list", "thread/search", "thread/search/stream"] {
            let mut frame = json!({"id": 1, "method": method, "params": {}});
            assert!(force_current_account_only(method, &mut frame));
            assert_eq!(frame["params"]["currentAccountOnly"], true);
        }
        let mut bad = json!({"id": 1, "method": "thread/list", "params": [1, 2]});
        assert!(!force_current_account_only("thread/list", &mut bad));
        let mut unrelated = json!({"id": 1, "method": "account/read", "params": []});
        assert!(force_current_account_only("account/read", &mut unrelated));
        assert_eq!(unrelated["params"], json!([]));
    }

    #[test]
    fn validate_config_allows_named_providers_but_rejects_openai_override() {
        let mut config = valid_isolated_config();
        config["model_providers"] = json!({
            "custom": {"name": "Custom", "base_url": "https://api.example.invalid/v1"}
        });
        validate_config(&config, "synthetic-account").unwrap();

        config["model_providers"]["openai"] = json!({"base_url": "https://other.invalid/v1"});
        let error = validate_config(&config, "synthetic-account").unwrap_err();
        assert!(error.to_string().contains("model_providers.openai"));
    }

    #[test]
    fn refresh_endpoint_validation_rejects_spoofed_loopback_urls() {
        validate_refresh_endpoint(OFFICIAL_REFRESH_ENDPOINT, "synthetic-client").unwrap();
        validate_refresh_endpoint("http://127.0.0.1:4321/oauth/token", "synthetic-client").unwrap();
        validate_refresh_endpoint("http://localhost:4321/oauth/token", "synthetic-client").unwrap();
        validate_refresh_endpoint("http://[::1]:4321/oauth/token", "synthetic-client").unwrap();

        for endpoint in [
            "http://127.0.0.1:80@evil.invalid/oauth/token",
            "http://localhost:@evil.invalid/oauth/token",
            "http://127.0.0.1.evil.invalid/oauth/token",
            "https://evil.invalid/oauth/token",
            "http://user:password@127.0.0.1:4321/oauth/token",
        ] {
            assert!(
                validate_refresh_endpoint(endpoint, "synthetic-client").is_err(),
                "endpoint must be rejected: {endpoint}"
            );
            assert!(!is_loopback_http_endpoint(endpoint));
        }
    }

    #[cfg(unix)]
    #[test]
    fn refresh_validation_rejects_other_account_or_workspace_responses() {
        let identity = synthetic_jwt_identity("synthetic-account", "synthetic-user");
        validate_refresh_request(
            &json!({"reason": "unauthorized", "previousAccountId": "synthetic-account"}),
            &identity,
        )
        .unwrap();
        assert!(validate_refresh_request(
            &json!({"reason": "unauthorized", "previousAccountId": "other-account"}),
            &identity,
        )
        .is_err());
        assert!(validate_refresh_request(&json!({"reason": "manual"}), &identity).is_err());

        let account = synthetic_account("codex:synthetic-user", "synthetic@example.invalid");
        let current = CredentialSnapshot::parse(
            &synthetic_snapshot(
                "synthetic-account",
                "synthetic-user",
                "synthetic@example.invalid",
                "team",
                &synthetic_jwt(
                    "synthetic-account",
                    "synthetic-user",
                    "synthetic@example.invalid",
                    "team",
                ),
                "synthetic-old-refresh",
            ),
            Some(&account),
        )
        .unwrap();
        let other_access = synthetic_jwt(
            "other-account",
            "synthetic-user",
            "synthetic@example.invalid",
            "team",
        );
        let error = build_refreshed_snapshot(
            &account,
            &current,
            OAuthRefreshResponse {
                access_token: Some(other_access.clone()),
                refresh_token: Some("synthetic-new-refresh".to_string()),
                id_token: None,
                token_type: Some("Bearer".to_string()),
                expires_in: Some(3600),
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("different ChatGPT"));
        assert!(!error.to_string().contains(&other_access));
    }

    #[cfg(unix)]
    #[test]
    fn coding_and_tui_commands_keep_profile_shared_home_and_remove_secrets() {
        let dir = tempdir().unwrap();
        let codex_home = dir.path().join("shared-codex-home");
        let options = CodexRunOptions {
            codex_executable: PathBuf::from("/fake/codex"),
            codex_home: codex_home.clone(),
            working_dir: dir.path().to_path_buf(),
            refresh_endpoint: None,
            refresh_client_id: None,
            socket_parent: None,
            print_identity: false,
        };

        let base = || build_codex_command_with_env(&options, std::iter::empty());
        let coding = coding_command_from_base(base());
        let coding_std = coding.as_std();
        let args: Vec<_> = coding_std
            .get_args()
            .map(|arg| arg.to_string_lossy().to_string())
            .collect();
        // 0.179/0.180 的 app-server 会拒绝 -p/--profile；profile 仅由 TUI 本地加载。
        assert!(!args.iter().any(|arg| arg == "-p" || arg == "--profile"));
        assert!(args
            .iter()
            .any(|arg| arg == "cli_auth_credentials_store=\"ephemeral\""));
        assert!(args
            .iter()
            .any(|arg| arg == "features.cli_resume_account_check=true"));
        assert!(args.iter().any(|arg| arg == "app-server"));
        assert!(args.iter().any(|arg| arg == "--stdio"));

        let coding_env: HashMap<_, _> = coding_std.get_envs().collect();
        assert_eq!(
            coding_env.get(std::ffi::OsStr::new("CODEX_HOME")),
            Some(&Some(codex_home.as_os_str()))
        );
        assert_eq!(
            coding_env.get(std::ffi::OsStr::new(
                "CODEX_INTERNAL_APP_SERVER_REMOTE_CONTROL_DISABLED"
            )),
            Some(&Some(std::ffi::OsStr::new("1")))
        );
        for removed in [
            "AGS_HOME",
            "AGS_KEY",
            "AGS_CRYPTO_PROVIDER",
            "OPENAI_API_KEY",
            "OPENAI_BASE_URL",
            "CODEX_API_KEY",
            "CODEX_ACCESS_TOKEN",
            "RUST_LOG",
        ] {
            assert_eq!(
                coding_env.get(std::ffi::OsStr::new(removed)),
                Some(&None),
                "{removed} must be explicitly removed from Codex child environment"
            );
        }
        assert!(!secret_child_env("CODEX_CA_CERTIFICATE"));
        assert!(!secret_child_env("CODEX_HOME"));
        assert!(secret_child_env("CODEX_API_KEY"));
        assert!(secret_child_env("OPENAI_API_KEY"));
        assert!(secret_child_env("AGS_KEY"));
        assert!(secret_child_env("RUST_LOG"));

        let tui = tui_command_from_base(
            base(),
            Path::new("/synthetic/ags.sock"),
            &[
                "-p".to_string(),
                "team".to_string(),
                "resume".to_string(),
                "--last".to_string(),
            ],
        );
        let tui_std = tui.as_std();
        let tui_args: Vec<_> = tui_std
            .get_args()
            .map(|arg| arg.to_string_lossy().to_string())
            .collect();
        assert!(tui_args
            .windows(2)
            .any(|pair| pair == ["--remote", "unix:///synthetic/ags.sock"]));
        assert!(tui_args.windows(2).any(|pair| pair == ["-p", "team"]));
        assert!(tui_args.ends_with(&[
            "-p".to_string(),
            "team".to_string(),
            "resume".to_string(),
            "--last".to_string()
        ]));
        let tui_env: HashMap<_, _> = tui_std.get_envs().collect();
        assert_eq!(
            tui_env.get(std::ffi::OsStr::new("CODEX_HOME")),
            Some(&Some(codex_home.as_os_str()))
        );
    }

    #[cfg(unix)]
    #[test]
    fn thread_owner_verification_rejects_cross_account_and_untagged_rollouts() {
        let dir = tempdir().unwrap();
        let identity = synthetic_jwt_identity("acct-a", "user-a");
        let write_meta = |name: &str, payload: Value| -> PathBuf {
            let path = dir.path().join(name);
            let line = json!({"timestamp": "2026-01-01T00:00:00Z", "type": "session_meta", "payload": payload});
            fs::write(&path, format!("{line}\n{{\"type\":\"ignored\"}}\n")).unwrap();
            path
        };
        let matching = write_meta(
            "matching.jsonl",
            json!({"creator_user_id": "user-a", "creator_account_id": "acct-a"}),
        );
        let other_account = write_meta(
            "other-account.jsonl",
            json!({"creator_user_id": "user-a", "creator_account_id": "acct-b"}),
        );
        let other_user = write_meta(
            "other-user.jsonl",
            json!({"creator_user_id": "user-b", "creator_account_id": "acct-a"}),
        );
        let untagged = write_meta("untagged.jsonl", json!({"account_scoped": false}));
        let malformed = dir.path().join("malformed.jsonl");
        fs::write(&malformed, b"not-json\n").unwrap();
        let wrong_record_type = dir.path().join("wrong-record-type.jsonl");
        let impostor = json!({
            "timestamp": "2026-01-01T00:00:00Z",
            "type": "response_item",
            "payload": {"creator_user_id": "user-a", "creator_account_id": "acct-a"}
        });
        fs::write(&wrong_record_type, format!("{impostor}\n")).unwrap();
        let user_only = write_meta("user-only.jsonl", json!({"creator_user_id": "user-a"}));
        let account_only = write_meta(
            "account-only.jsonl",
            json!({"creator_account_id": "acct-a"}),
        );

        assert!(thread_owner_allowed(
            &json!({"path": matching, "ephemeral": false}),
            &identity
        ));
        for path in [
            other_account,
            other_user,
            untagged,
            malformed,
            wrong_record_type,
            user_only,
            account_only,
        ] {
            assert!(
                !thread_owner_allowed(&json!({"path": path, "ephemeral": false}), &identity),
                "thread should be rejected: {}",
                path.display()
            );
        }
        assert!(!thread_owner_allowed(
            &json!({"path": dir.path().join("missing"), "ephemeral": false}),
            &identity
        ));
        assert!(!thread_owner_allowed(
            &json!({"path": null, "ephemeral": false}),
            &identity
        ));
        assert!(thread_owner_allowed(
            &json!({"path": null, "ephemeral": true}),
            &identity
        ));
    }

    #[cfg(unix)]
    fn synthetic_jwt_identity(account_id: &str, user_id: &str) -> CodexIdentity {
        let token = synthetic_jwt(account_id, user_id, "synthetic@example.invalid", "team");
        let parsed = parse_jwt_identity(&token, "access_token").unwrap();
        CodexIdentity {
            account_id: parsed.account_id.unwrap(),
            user_id: parsed.user_id.unwrap(),
            email: parsed.email,
            plan_type: parsed.plan_type,
            fedramp: parsed.fedramp,
        }
    }

    #[test]
    fn version_parser_accepts_supported_versions_and_rejects_old() {
        assert_eq!(parse_version("0.179.0"), Some((0, 179, 0)));
        assert_eq!(parse_version("0.180.0-alpha.1"), Some((0, 180, 0)));
        assert_eq!(parse_version("codex-cli"), None);
    }

    #[cfg(unix)]
    type TestUi = tokio_tungstenite::WebSocketStream<tokio::net::UnixStream>;
    #[cfg(unix)]
    type PeerLines =
        tokio::io::Lines<tokio::io::BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>;
    #[cfg(unix)]
    type PeerWriter = tokio::io::WriteHalf<tokio::io::DuplexStream>;

    #[cfg(unix)]
    fn valid_isolated_config() -> Value {
        json!({
            "model_provider": null,
            "model_providers": {},
            "cli_auth_credentials_store": "ephemeral",
            "chatgpt_base_url": "https://chatgpt.com/backend-api/",
            "openai_base_url": null,
            "forced_login_method": null,
            "forced_chatgpt_workspace_id": null,
        })
    }

    #[cfg(unix)]
    async fn bridge_socket_pair() -> (TestUi, UiSocket) {
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_FRAME))
            .max_frame_size(Some(MAX_FRAME))
            .max_write_buffer_size(MAX_FRAME * 2);
        let (ui_stream, bridge_stream) = tokio::net::UnixStream::pair().unwrap();
        let (accepted, connected) = tokio::join!(
            tokio_tungstenite::accept_async_with_config(bridge_stream, Some(config)),
            tokio_tungstenite::client_async("ws://localhost/", ui_stream),
        );
        (connected.unwrap().0, accepted.unwrap())
    }

    #[cfg(unix)]
    async fn ui_send(socket: &mut TestUi, value: Value) {
        timeout(
            Duration::from_secs(5),
            socket.send(Message::Text(value.to_string().into())),
        )
        .await
        .unwrap()
        .unwrap();
    }

    #[cfg(unix)]
    async fn ui_recv(socket: &mut TestUi) -> Value {
        loop {
            let message = timeout(Duration::from_secs(5), socket.next())
                .await
                .expect("timed out waiting for bridge response")
                .expect("bridge socket closed")
                .expect("bridge socket read failed");
            match message {
                Message::Text(text) => return serde_json::from_str(&text).unwrap(),
                Message::Ping(_) | Message::Pong(_) => {}
                other => panic!("unexpected bridge websocket frame: {other:?}"),
            }
        }
    }

    #[cfg(unix)]
    async fn ui_initialize(socket: &mut TestUi) {
        ui_send(
            socket,
            json!({
                "id": 1,
                "method": "initialize",
                "params": {
                    "clientInfo": {"name": "codex-tui", "version": "0.180.0"},
                    "capabilities": {"other": true}
                }
            }),
        )
        .await;
        let response = ui_recv(socket).await;
        assert_eq!(response["id"], 1);
        assert_eq!(response["result"]["userAgent"], "synthetic-app-server");
        ui_send(socket, json!({"method": "initialized"})).await;
    }

    #[cfg(unix)]
    async fn peer_send(writer: &mut PeerWriter, value: Value) {
        writer
            .write_all(format!("{value}\n").as_bytes())
            .await
            .unwrap();
        writer.flush().await.unwrap();
    }

    #[cfg(unix)]
    async fn peer_recv(reader: &mut PeerLines) -> Option<Value> {
        let line = timeout(Duration::from_secs(5), reader.next_line())
            .await
            .expect("timed out waiting for app-server bridge input")
            .expect("app-server bridge read failed");
        line.map(|line| serde_json::from_str(&line).unwrap())
    }

    #[cfg(unix)]
    async fn peer_expect(reader: &mut PeerLines) -> Value {
        peer_recv(reader)
            .await
            .expect("app-server bridge disconnected unexpectedly")
    }

    #[cfg(unix)]
    async fn accept_isolated_startup(
        reader: &mut PeerLines,
        writer: &mut PeerWriter,
        access_token: &str,
        account_id: &str,
        plan_type: &str,
        working_dir: &Path,
    ) {
        let initialize = peer_expect(reader).await;
        assert_eq!(initialize["method"], "initialize");
        assert_eq!(initialize["params"]["clientInfo"]["name"], "codex-tui");
        assert_eq!(
            initialize["params"]["capabilities"]["experimentalApi"],
            true
        );
        peer_send(
            writer,
            json!({"id": initialize["id"], "result": {"userAgent": "synthetic-app-server"}}),
        )
        .await;

        let initialized = peer_expect(reader).await;
        assert_eq!(initialized["method"], "initialized");

        let config = peer_expect(reader).await;
        assert_eq!(config["method"], "config/read");
        assert_eq!(config["params"]["includeLayers"], false);
        assert_eq!(
            config["params"]["cwd"],
            Value::String(working_dir.to_string_lossy().into_owned())
        );
        peer_send(
            writer,
            json!({
                "id": config["id"],
                "result": {"config": valid_isolated_config(), "origins": {}, "layers": null}
            }),
        )
        .await;

        let login = peer_expect(reader).await;
        assert_eq!(login["method"], "account/login/start");
        assert_eq!(login["params"]["type"], "chatgptAuthTokens");
        assert_eq!(login["params"]["accessToken"], access_token);
        assert_eq!(login["params"]["chatgptAccountId"], account_id);
        assert_eq!(login["params"]["chatgptPlanType"], plan_type);
        peer_send(
            writer,
            json!({"id": login["id"], "result": {"type": "chatgptAuthTokens"}}),
        )
        .await;

        let account = peer_expect(reader).await;
        assert_eq!(account["method"], "account/read");
        assert_eq!(account["params"]["refreshToken"], false);
        peer_send(
            writer,
            json!({
                "id": account["id"],
                "result": {
                    "account": {
                        "type": "chatgpt",
                        "email": "synthetic@example.invalid",
                        "planType": plan_type
                    },
                    "requiresOpenaiAuth": true,
                    "userId": "synthetic-user"
                }
            }),
        )
        .await;
    }

    struct SyntheticRefreshFixture {
        dir: tempfile::TempDir,
        store: Store,
        account: Account,
        snapshot: CredentialSnapshot,
        old_access: String,
        new_access: String,
        refresh_token: String,
    }

    #[cfg(unix)]
    fn synthetic_refresh_fixture() -> SyntheticRefreshFixture {
        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().join("codex"));
        let crypto = EnvCryptoProvider::with_explicit_key(Some("synthetic-refresh-key"));
        let account = synthetic_account("codex:synthetic-user", "synthetic@example.invalid");
        let old_access = synthetic_jwt(
            "synthetic-account",
            "synthetic-user",
            "synthetic@example.invalid",
            "team",
        );
        let new_access = synthetic_jwt_with_signature(
            "synthetic-account",
            "synthetic-user",
            "synthetic@example.invalid",
            "team",
            "synthetic-signature-refreshed",
        );
        let refresh_token = "synthetic-old-refresh".to_string();
        let raw = synthetic_snapshot(
            "synthetic-account",
            "synthetic-user",
            "synthetic@example.invalid",
            "team",
            &old_access,
            &refresh_token,
        );
        store.write_account(&account.key, &raw, &crypto).unwrap();
        let snapshot = CredentialSnapshot::parse(&raw, Some(&account)).unwrap();
        SyntheticRefreshFixture {
            dir,
            store,
            account,
            snapshot,
            old_access,
            new_access,
            refresh_token,
        }
    }

    #[cfg(unix)]
    fn write_synthetic_rollout(
        path: &Path,
        creator_user: Option<&str>,
        creator_account: Option<&str>,
    ) {
        let mut payload = json!({"account_scoped": creator_account.is_some()});
        if let Some(value) = creator_user {
            payload["creator_user_id"] = json!(value);
        }
        if let Some(value) = creator_account {
            payload["creator_account_id"] = json!(value);
        }
        let line = json!({
            "timestamp": "2026-01-01T00:00:00Z",
            "type": "session_meta",
            "payload": payload,
        });
        fs::write(path, format!("{line}\n")).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bridge_enforces_isolated_account_and_thread_ownership() {
        let fixture = synthetic_refresh_fixture();
        let crypto = EnvCryptoProvider::with_explicit_key(Some("synthetic-refresh-key"));
        let working_dir = fixture.dir.path().join("workspace");
        fs::create_dir_all(&working_dir).unwrap();
        let matching_rollout = fixture.dir.path().join("matching-rollout.jsonl");
        let foreign_rollout = fixture.dir.path().join("foreign-rollout.jsonl");
        write_synthetic_rollout(
            &matching_rollout,
            Some("synthetic-user"),
            Some("synthetic-account"),
        );
        write_synthetic_rollout(&foreign_rollout, Some("other-user"), Some("other-account"));

        let coordinator = RefreshCoordinator::new(
            fixture.store.clone(),
            &crypto,
            &fixture.account,
            fixture.snapshot.clone(),
            "http://127.0.0.1:9/oauth/token".to_string(),
            "synthetic-client".to_string(),
        )
        .unwrap();

        let (mut ui, bridge_socket) = bridge_socket_pair().await;
        let (coding_client, coding_server) = tokio::io::duplex(512 * 1024);
        let mut coding = Rpc::test_connection(coding_client);
        let (server_read, mut server_write) = tokio::io::split(coding_server);
        let mut server_lines = BufReader::new(server_read).lines();

        let access_token = fixture.old_access.clone();
        let ui_task = tokio::spawn(async move {
            ui_initialize(&mut ui).await;

            let approval = ui_recv(&mut ui).await;
            assert_eq!(approval["id"], 41);
            assert_eq!(approval["method"], "synthetic/approval");
            ui_send(&mut ui, json!({"id": 41, "result": {"approved": true}})).await;

            ui_send(
                &mut ui,
                json!({
                    "id": 2,
                    "method": "thread/list",
                    "params": {"limit": 5, "currentAccountOnly": false}
                }),
            )
            .await;
            let listed = ui_recv(&mut ui).await;
            assert_eq!(listed["id"], 2);
            assert_eq!(listed["result"]["data"], json!([]));

            let blocked = [
                (3, "account/logout", json!({})),
                (
                    4,
                    "config/value/write",
                    json!({
                        "keyPath": "model_provider",
                        "value": "other",
                        "mergeStrategy": "replace"
                    }),
                ),
                (5, "modelProvider/default/set", json!({"provider": "other"})),
                (
                    6,
                    "externalAgentConfig/import",
                    json!({"path": "/synthetic"}),
                ),
                (7, "thread/start", json!({"modelProvider": "other"})),
                (8, "thread/list", json!([1, 2])),
                (
                    9,
                    "thread/resume",
                    json!({"threadId": "x", "path": "/synthetic/other.jsonl"}),
                ),
            ];
            for (id, method, params) in blocked {
                ui_send(
                    &mut ui,
                    json!({"id": id, "method": method, "params": params}),
                )
                .await;
                let rejected = ui_recv(&mut ui).await;
                assert_eq!(rejected["id"], id);
                assert!(
                    rejected["error"]["message"].as_str().is_some(),
                    "{method} should be rejected"
                );
                assert!(!rejected.to_string().contains(&access_token));
            }

            ui_send(
                &mut ui,
                json!({"id": 10, "method": "thread/resume", "params": {"threadId": "foreign"}}),
            )
            .await;
            let rejected = ui_recv(&mut ui).await;
            assert_eq!(rejected["id"], 10);
            assert!(rejected["error"]["message"]
                .as_str()
                .unwrap()
                .contains("无法验证该 thread"));

            ui_send(
                &mut ui,
                json!({"id": 11, "method": "thread/fork", "params": {"threadId": "matching"}}),
            )
            .await;
            let forked = ui_recv(&mut ui).await;
            assert_eq!(forked["id"], 11);
            assert_eq!(forked["result"]["thread"]["id"], "forked-synthetic");

            ui_send(
                &mut ui,
                json!({
                    "id": 12,
                    "method": "thread/read",
                    "params": {"threadId": "foreign", "includeTurns": true}
                }),
            )
            .await;
            let rejected_read = ui_recv(&mut ui).await;
            assert_eq!(rejected_read["id"], 12);
            assert!(rejected_read["error"]["message"]
                .as_str()
                .unwrap()
                .contains("跨账号历史"));

            ui_send(
                &mut ui,
                json!({
                    "id": 13,
                    "method": "thread/turns/list",
                    "params": {"threadId": "matching", "limit": 10}
                }),
            )
            .await;
            let turns = ui_recv(&mut ui).await;
            assert_eq!(turns["id"], 13);
            assert_eq!(turns["result"]["data"], json!([]));

            ui_send(
                &mut ui,
                json!({"id": 14, "method": "account/read", "params": {}}),
            )
            .await;
            let account = ui_recv(&mut ui).await;
            assert_eq!(account["id"], 14);
            assert!(account["result"]["account"].is_null());
            ui.close(None).await.unwrap();
        });

        let peer = async {
            accept_isolated_startup(
                &mut server_lines,
                &mut server_write,
                &fixture.old_access,
                "synthetic-account",
                "team",
                &working_dir,
            )
            .await;

            peer_send(
                &mut server_write,
                json!({"id": 41, "method": "synthetic/approval", "params": {}}),
            )
            .await;
            let approval_response = peer_expect(&mut server_lines).await;
            assert_eq!(
                approval_response,
                json!({"id": 41, "result": {"approved": true}})
            );

            let thread_list = peer_expect(&mut server_lines).await;
            assert_eq!(thread_list["method"], "thread/list");
            assert_eq!(thread_list["params"]["currentAccountOnly"], true);
            assert_eq!(thread_list["params"]["limit"], 5);
            peer_send(
                &mut server_write,
                json!({"id": thread_list["id"], "result": {"data": []}}),
            )
            .await;

            let read_foreign = peer_expect(&mut server_lines).await;
            assert_eq!(read_foreign["method"], "thread/read");
            assert_eq!(read_foreign["params"]["threadId"], "foreign");
            peer_send(
                &mut server_write,
                json!({
                    "id": read_foreign["id"],
                    "result": {"thread": {
                        "id": "foreign",
                        "modelProvider": "openai",
                        "cwd": working_dir,
                        "path": foreign_rollout,
                        "ephemeral": false
                    }}
                }),
            )
            .await;

            let read_matching = peer_expect(&mut server_lines).await;
            assert_eq!(read_matching["method"], "thread/read");
            assert_eq!(read_matching["params"]["threadId"], "matching");
            peer_send(
                &mut server_write,
                json!({
                    "id": read_matching["id"],
                    "result": {"thread": {
                        "id": "matching",
                        "modelProvider": "openai",
                        "cwd": working_dir,
                        "path": matching_rollout,
                        "ephemeral": false
                    }}
                }),
            )
            .await;

            let config = peer_expect(&mut server_lines).await;
            assert_eq!(config["method"], "config/read");
            assert_eq!(
                config["params"]["cwd"],
                Value::String(working_dir.to_string_lossy().into_owned())
            );
            peer_send(
                &mut server_write,
                json!({
                    "id": config["id"],
                    "result": {
                        "config": valid_isolated_config(),
                        "origins": {},
                        "layers": null
                    }
                }),
            )
            .await;

            let fork = peer_expect(&mut server_lines).await;
            assert_eq!(fork["method"], "thread/fork");
            assert_eq!(fork["params"]["threadId"], "matching");
            peer_send(
                &mut server_write,
                json!({
                    "id": fork["id"],
                    "result": {"thread": {"id": "forked-synthetic"}}
                }),
            )
            .await;

            let reject_read_foreign = peer_expect(&mut server_lines).await;
            assert_eq!(reject_read_foreign["method"], "thread/read");
            assert_eq!(reject_read_foreign["params"]["threadId"], "foreign");
            assert_eq!(reject_read_foreign["params"]["includeTurns"], false);
            peer_send(
                &mut server_write,
                json!({
                    "id": reject_read_foreign["id"],
                    "result": {"thread": {
                        "id": "foreign",
                        "modelProvider": "openai",
                        "cwd": working_dir,
                        "path": foreign_rollout,
                        "ephemeral": false
                    }}
                }),
            )
            .await;

            let turns = peer_expect(&mut server_lines).await;
            assert_eq!(turns["method"], "thread/turns/list");
            assert_eq!(turns["params"]["threadId"], "matching");
            peer_send(
                &mut server_write,
                json!({"id": turns["id"], "result": {"data": []}}),
            )
            .await;

            let account = peer_expect(&mut server_lines).await;
            assert_eq!(account["method"], "account/read");
            peer_send(
                &mut server_write,
                json!({"id": account["id"], "result": {"account": null}}),
            )
            .await;
        };

        let (bridge_result, ()) = tokio::join!(
            run_bridge(bridge_socket, &mut coding, &coordinator, &working_dir),
            peer
        );
        bridge_result.unwrap();
        ui_task.await.unwrap();
    }

    struct ChunkedReader {
        chunks: Vec<Vec<u8>>,
        index: usize,
        offset: usize,
    }

    impl tokio::io::AsyncRead for ChunkedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.index >= self.chunks.len() {
                return Poll::Ready(Ok(()));
            }
            let remaining = &self.chunks[self.index][self.offset..];
            let count = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..count]);
            self.offset += count;
            if self.offset == self.chunks[self.index].len() {
                self.index += 1;
                self.offset = 0;
            }
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn read_frame_accepts_fragmented_json_line() {
        let reader = ChunkedReader {
            chunks: vec![
                b"{\"id\":1,\"method\":\"".to_vec(),
                b"config/read\",\"params\":{}}\n".to_vec(),
            ],
            index: 0,
            offset: 0,
        };
        let mut reader: BufReader<Box<dyn AsyncRead + Unpin + Send>> =
            BufReader::new(Box::new(reader));
        let frame = read_frame(&mut reader).await.unwrap();
        assert_eq!(frame["method"], "config/read");
        assert_eq!(frame["id"], 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bridge_serves_refresh_callback_and_updates_encrypted_store_atomically() {
        let fixture = synthetic_refresh_fixture();
        let crypto = EnvCryptoProvider::with_explicit_key(Some("synthetic-refresh-key"));
        let working_dir = fixture.dir.path().join("workspace");
        fs::create_dir_all(&working_dir).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let request_counter = requests.clone();
        let response_access_token = fixture.new_access.clone();
        let old_refresh = fixture.refresh_token.clone();
        let http_server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            request_counter.fetch_add(1, Ordering::SeqCst);
            let body = read_http_body(&mut socket).await;
            let request: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(request["grant_type"], "refresh_token");
            assert_eq!(request["client_id"], "synthetic-client");
            assert_eq!(request["refresh_token"], old_refresh);
            assert_eq!(request["refresh_reason"], "unauthorized_recovery");
            let response_body = serde_json::to_string(&json!({
                "access_token": response_access_token,
                "refresh_token": "synthetic-new-refresh",
                "token_type": "Bearer",
                "expires_in": 3600
            }))
            .unwrap();
            write_http_response(&mut socket, 200, "OK", &response_body).await;
        });

        let coordinator = RefreshCoordinator::new(
            fixture.store.clone(),
            &crypto,
            &fixture.account,
            fixture.snapshot.clone(),
            format!("http://{address}/oauth/token"),
            "synthetic-client".to_string(),
        )
        .unwrap();

        let (mut ui, bridge_socket) = bridge_socket_pair().await;
        let (coding_client, coding_server) = tokio::io::duplex(512 * 1024);
        let mut coding = Rpc::test_connection(coding_client);
        let (server_read, mut server_write) = tokio::io::split(coding_server);
        let mut server_lines = BufReader::new(server_read).lines();

        let peer_working_dir = working_dir.clone();
        let ui_task = tokio::spawn(async move {
            ui_initialize(&mut ui).await;
            let refreshed = ui_recv(&mut ui).await;
            assert_eq!(refreshed["method"], "synthetic/refreshed");
            ui.close(None).await.unwrap();
        });

        let peer = async {
            accept_isolated_startup(
                &mut server_lines,
                &mut server_write,
                &fixture.old_access,
                "synthetic-account",
                "team",
                &peer_working_dir,
            )
            .await;
            peer_send(
                &mut server_write,
                json!({
                    "id": 42,
                    "method": "account/chatgptAuthTokens/refresh",
                    "params": {
                        "reason": "unauthorized",
                        "previousAccountId": "synthetic-account"
                    }
                }),
            )
            .await;
            let response = peer_expect(&mut server_lines).await;
            assert_eq!(response["id"], 42);
            assert_eq!(response["result"]["accessToken"], fixture.new_access);
            assert_eq!(response["result"]["chatgptAccountId"], "synthetic-account");
            assert_eq!(response["result"]["chatgptPlanType"], "team");
            assert!(!response.to_string().contains(&fixture.refresh_token));
            peer_send(
                &mut server_write,
                json!({"method": "synthetic/refreshed", "params": {}}),
            )
            .await;
        };

        let (bridge_result, ()) = tokio::join!(
            run_bridge(bridge_socket, &mut coding, &coordinator, &working_dir),
            peer
        );
        bridge_result.unwrap();
        ui_task.await.unwrap();
        http_server.await.unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 1);

        let ciphertext = fixture
            .store
            .read_account_ciphertext(&fixture.account.key)
            .unwrap();
        assert!(!ciphertext
            .windows(fixture.new_access.len())
            .any(|window| window == fixture.new_access.as_bytes()));
        assert!(!ciphertext
            .windows(fixture.refresh_token.len())
            .any(|window| window == fixture.refresh_token.as_bytes()));
        let stored = CredentialSnapshot::parse(
            &fixture
                .store
                .read_account(&fixture.account.key, &crypto)
                .unwrap(),
            Some(&fixture.account),
        )
        .unwrap();
        assert_eq!(stored.access_token, fixture.new_access);
        assert_eq!(
            stored.refresh_token.as_deref(),
            Some("synthetic-new-refresh")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refresh_coordinators_serialize_concurrent_refresh_and_update_atomically() {
        use tokio::net::TcpListener;

        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().join("codex"));
        let crypto = EnvCryptoProvider::with_explicit_key(Some("synthetic-refresh-key"));
        let account = synthetic_account("codex:synthetic-user", "synthetic@example.invalid");
        let old_access = synthetic_jwt(
            "synthetic-account",
            "synthetic-user",
            "synthetic@example.invalid",
            "team",
        );
        let new_access = synthetic_jwt_with_signature(
            "synthetic-account",
            "synthetic-user",
            "synthetic@example.invalid",
            "team",
            "synthetic-signature-refreshed",
        );
        assert_ne!(old_access, new_access);
        let old_snapshot = CredentialSnapshot::parse(
            &synthetic_snapshot(
                "synthetic-account",
                "synthetic-user",
                "synthetic@example.invalid",
                "team",
                &old_access,
                "synthetic-old-refresh",
            ),
            Some(&account),
        )
        .unwrap();
        store
            .write_account(
                &account.key,
                &synthetic_snapshot(
                    "synthetic-account",
                    "synthetic-user",
                    "synthetic@example.invalid",
                    "team",
                    &old_access,
                    "synthetic-old-refresh",
                ),
                &crypto,
            )
            .unwrap();
        let before_ciphertext = store.read_account_ciphertext(&account.key).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let request_counter = requests.clone();
        let response_access_token = new_access.clone();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            request_counter.fetch_add(1, Ordering::SeqCst);
            let body = read_http_body(&mut socket).await;
            let request: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(request["grant_type"], "refresh_token");
            assert_eq!(request["client_id"], "synthetic-client");
            assert_eq!(request["refresh_token"], "synthetic-old-refresh");
            assert_eq!(request["refresh_reason"], "unauthorized_recovery");
            let response_body = serde_json::to_string(&json!({
                "access_token": response_access_token,
                "refresh_token": "synthetic-new-refresh",
                "token_type": "Bearer",
                "expires_in": 3600
            }))
            .unwrap();
            write_http_response(&mut socket, 200, "OK", &response_body).await;
            if timeout(Duration::from_millis(250), listener.accept())
                .await
                .is_ok_and(|result| result.is_ok())
            {
                request_counter.fetch_add(1, Ordering::SeqCst);
            }
        });

        let endpoint = format!("http://{address}/oauth/token");
        let first = RefreshCoordinator::new(
            store.clone(),
            &crypto,
            &account,
            old_snapshot.clone(),
            endpoint.clone(),
            "synthetic-client".to_string(),
        )
        .unwrap();
        let second = RefreshCoordinator::new(
            store.clone(),
            &crypto,
            &account,
            old_snapshot,
            endpoint,
            "synthetic-client".to_string(),
        )
        .unwrap();
        let params = json!({
            "reason": "unauthorized",
            "previousAccountId": "synthetic-account"
        });
        let (first_result, second_result) =
            tokio::join!(first.refresh(&params), second.refresh(&params));
        let first_result = first_result.unwrap();
        let second_result = second_result.unwrap();
        assert_eq!(first_result["accessToken"], new_access);
        assert_eq!(second_result["accessToken"], new_access);
        server.await.unwrap();
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "并发刷新只能向端点发送一次"
        );

        let final_ciphertext = store.read_account_ciphertext(&account.key).unwrap();
        assert_ne!(final_ciphertext, before_ciphertext);
        let final_snapshot = CredentialSnapshot::parse(
            &store.read_account(&account.key, &crypto).unwrap(),
            Some(&account),
        )
        .unwrap();
        assert_eq!(final_snapshot.access_token, new_access);
        assert_eq!(
            final_snapshot.refresh_token.as_deref(),
            Some("synthetic-new-refresh")
        );
        assert!(!final_ciphertext
            .windows(new_access.len())
            .any(|window| window == new_access.as_bytes()));
        let lock_dir = store.dir().join("refresh-locks");
        assert_eq!(
            fs::metadata(&lock_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refresh_401_requires_explicit_relogin_without_leaking_or_overwriting() {
        use tokio::net::TcpListener;

        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().join("codex"));
        let crypto = EnvCryptoProvider::with_explicit_key(Some("synthetic-refresh-key"));
        let account = synthetic_account("codex:synthetic-user", "synthetic@example.invalid");
        let access = synthetic_jwt(
            "synthetic-account",
            "synthetic-user",
            "synthetic@example.invalid",
            "team",
        );
        let refresh = "synthetic-refresh-that-must-not-leak";
        let raw = synthetic_snapshot(
            "synthetic-account",
            "synthetic-user",
            "synthetic@example.invalid",
            "team",
            &access,
            refresh,
        );
        store.write_account(&account.key, &raw, &crypto).unwrap();
        let before = store.read_account_ciphertext(&account.key).unwrap();
        let snapshot = CredentialSnapshot::parse(&raw, Some(&account)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let body = read_http_body(&mut socket).await;
            let request: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(request["grant_type"], "refresh_token");
            assert_eq!(request["client_id"], "synthetic-client");
            assert_eq!(request["refresh_reason"], "unauthorized_recovery");
            assert_eq!(request["refresh_token"], refresh);
            write_http_response(&mut socket, 401, "Unauthorized", "{}").await;
        });
        let coordinator = RefreshCoordinator::new(
            store.clone(),
            &crypto,
            &account,
            snapshot,
            format!("http://{address}/oauth/token"),
            "synthetic-client".to_string(),
        )
        .unwrap();
        let error = coordinator
            .refresh(&json!({"reason": "unauthorized", "previousAccountId": "synthetic-account"}))
            .await
            .unwrap_err();
        server.await.unwrap();
        let message = format!("{error:#}");
        assert!(message.contains("重新登录"), "unexpected error: {message}");
        assert!(!message.contains(refresh));
        assert!(!message.contains(&access));
        assert_eq!(store.read_account_ciphertext(&account.key).unwrap(), before);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn private_socket_is_private_and_removed_on_drop() {
        let dir = tempdir().unwrap();
        let socket = PrivateSocket::create(Some(dir.path())).unwrap();
        let path = socket.path.clone();
        let socket_dir = path.parent().unwrap().to_path_buf();
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            fs::metadata(&socket_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(listener);
        drop(socket);
        assert!(!socket_dir.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rpc_shutdown_terminates_child_process_group() {
        let mut command = Command::new("sleep");
        command.arg("30");
        let mut rpc = Rpc::spawn(command).unwrap();
        let pid = rpc
            .process_group
            .expect("app-server should have a process group");
        let started = std::time::Instant::now();
        rpc.shutdown().await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        let result = unsafe { libc::kill(pid as i32, 0) };
        assert_eq!(result, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    async fn read_http_body(socket: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 1024];
        loop {
            let read = socket.read(&mut buffer).await.unwrap();
            assert!(read > 0, "HTTP client closed before sending headers");
            bytes.extend_from_slice(&buffer[..read]);
            if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                let header_end = position + 4;
                let headers = String::from_utf8_lossy(&bytes[..header_end]);
                let length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while bytes.len() < header_end + length {
                    let read = socket.read(&mut buffer).await.unwrap();
                    assert!(read > 0, "HTTP client closed before sending body");
                    bytes.extend_from_slice(&buffer[..read]);
                }
                return bytes[header_end..header_end + length].to_vec();
            }
        }
    }

    async fn write_http_response(
        socket: &mut tokio::net::TcpStream,
        status: u16,
        reason: &str,
        body: &str,
    ) {
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(response.as_bytes()).await.unwrap();
        socket.flush().await.unwrap();
    }
}
