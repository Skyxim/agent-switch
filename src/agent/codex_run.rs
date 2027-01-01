//! 使用已保存账号运行独立的 Codex 会话。
//!
//! 该模块保持真实 `CODEX_HOME` 不变（配置、Skills、sessions 与数据库继续共享），
//! 只把认证材料保存在内存中，并通过外部 app-server 的 `chatgptAuthTokens`
//! 登录流程注入。仅预热时可只读借用身份匹配的当前登录。

use crate::agent::CodexAgent;
use crate::crypto::CryptoProvider;
use crate::vault::{probe_provider_write, verify_provider_frame, Account, Store};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{DateTime, SecondsFormat, Utc};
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

/// Codex CLI 的最低兼容版本。0.179 与 0.180 均提供 `chatgptAuthTokens` 登录与
/// 刷新回调；本模块只负责认证注入，其余协议行为交由原版 Codex。
pub const MIN_SUPPORTED_CODEX_VERSION: (u64, u64, u64) = (0, 179, 0);

/// 预热请求的默认模型；可用 AGS 配置覆盖。
pub const CODEX_WARMUP_DEFAULT_MODEL: &str = "gpt-6-luna";
/// 预热固定发送一次简短、无工具依赖的对话。
pub const CODEX_WARMUP_PROMPT: &str = "Hello World";
/// 预热固定使用最低推理档，避免消耗额外推理预算。
pub const CODEX_WARMUP_REASONING_EFFORT: &str = "low";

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

/// 一次性 Codex 预热的结果。请求成功后才会查询额度；额度回读独立返回，
/// 以区分请求失败和窗口未变化。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodexWarmupOutcome {
    RequestFailed(String),
    WindowAlreadyActive {
        model: String,
        quota: String,
    },
    WindowChanged {
        model: String,
        before: String,
        after: String,
    },
    WindowUnchanged {
        model: String,
        before: String,
        after: String,
    },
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
/// 只负责把已保存账号的认证材料注入 app-server；配置、provider、profile、
/// 历史、会话重启/恢复、工作区和 Codex 子命令均由原版 Codex 自己处理。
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
    let (account, _) = resolve_account(store, query)?;
    run_account(store, crypto, &account, codex_args, options, None).await
}

fn resolve_account(store: &Store, query: &str) -> Result<(Account, Option<String>)> {
    let registry = store.load_registry()?;
    let index = match registry.index_of(query) {
        Some(index) => index,
        None => registry.find(query)?,
    };
    let account = registry.accounts[index].clone();
    Ok((account, registry.active))
}

async fn run_account(
    store: &Store,
    crypto: &dyn CryptoProvider,
    account: &Account,
    codex_args: &[String],
    options: CodexRunOptions,
    current: Option<&[u8]>,
) -> Result<i32> {
    let saved;
    let raw = if let Some(raw) = current {
        raw
    } else {
        saved = store.read_account(&account.key, crypto).with_context(|| {
            format!(
                "failed to load saved Codex account '{}'",
                display_account(account)
            )
        })?;
        &saved
    };
    let snapshot = CredentialSnapshot::parse(raw, Some(account))?;

    let endpoint = options
        .refresh_endpoint
        .clone()
        .unwrap_or_else(|| OFFICIAL_REFRESH_ENDPOINT.to_string());
    let client_id = options
        .refresh_client_id
        .clone()
        .unwrap_or_else(|| OFFICIAL_OAUTH_CLIENT_ID.to_string());

    let mut coordinator = RefreshCoordinator::new(
        store.clone(),
        crypto,
        account,
        snapshot,
        endpoint,
        client_id,
    )?;

    coordinator.borrowed_login = current.is_some();
    let codex_version = check_codex_version(&options).await?;
    if options.print_identity {
        eprintln!(
            "Codex isolated session: {}",
            coordinator.identity().describe_for_display(account)
        );
    }

    run_isolated_bridge(store, &options, &coordinator, codex_args, codex_version).await
}

/// 用已保存账号执行一次隔离的非交互式 `codex exec` 预热请求，不保留会话，
/// 也不切换全局 active 或写入真实 `CODEX_HOME/auth.json`。
pub async fn warmup_codex_account(
    store: &Store,
    crypto: &dyn CryptoProvider,
    query: &str,
    model: &str,
) -> Result<CodexWarmupOutcome> {
    let options = CodexRunOptions::from_environment()?;
    warmup_with_agent(
        store,
        crypto,
        query,
        model,
        async move |account, args, current| {
            run_account(store, crypto, account, &args, options, current).await
        },
        &CodexAgent::new(),
        super::codex::USAGE_URL,
    )
    .await
}

pub async fn warmup_codex_account_with_options(
    store: &Store,
    crypto: &dyn CryptoProvider,
    query: &str,
    model: &str,
    options: CodexRunOptions,
) -> Result<CodexWarmupOutcome> {
    let agent = CodexAgent::with_home(options.codex_home.clone());
    warmup_with_agent(
        store,
        crypto,
        query,
        model,
        async move |account, args, current| {
            run_account(store, crypto, account, &args, options, current).await
        },
        &agent,
        super::codex::USAGE_URL,
    )
    .await
}

async fn warmup_with_agent(
    store: &Store,
    crypto: &dyn CryptoProvider,
    query: &str,
    model: &str,
    run: impl AsyncFnOnce(&Account, Vec<String>, Option<&[u8]>) -> Result<i32>,
    agent: &CodexAgent,
    endpoint: &str,
) -> Result<CodexWarmupOutcome> {
    let (account, active) = resolve_account(store, query)?;
    // 固定本次预热借用的登录，避免前后查询之间切换桌面账号。
    let current = agent.current_for_account(&account.key, active.as_deref());
    let client = reqwest::Client::new();
    warmup_codex_account_isolated(
        model,
        || {
            CodexAgent::query_account_usage(
                &client,
                endpoint,
                store,
                crypto,
                &account.key,
                current.as_deref(),
            )
        },
        |args| run(&account, args, current.as_deref()),
    )
    .await
}

/// 预热的核心实现。额度读取与隔离调用均可注入，测试不会启动真实 Codex 或访问
/// 网络；生产入口仍经由现有隔离运行与额度查询实现。
async fn warmup_codex_account_isolated<QueryUsage, QueryFuture, RunRequest, RunFuture>(
    model: &str,
    mut query_usage: QueryUsage,
    run_request: RunRequest,
) -> Result<CodexWarmupOutcome>
where
    QueryUsage: FnMut() -> QueryFuture,
    QueryFuture: std::future::Future<
        Output = Result<(crate::agent::dto::CodexUsageResponse, DateTime<Utc>)>,
    >,
    RunRequest: FnOnce(Vec<String>) -> RunFuture,
    RunFuture: std::future::Future<Output = Result<i32>>,
{
    let before = five_hour_window(
        query_usage()
            .await
            .context("Pre-warmup quota check failed")?,
    )?;
    if let Some(window) = before
        .as_ref()
        .filter(|window| is_5h_window_counting_down(window))
    {
        return Ok(CodexWarmupOutcome::WindowAlreadyActive {
            model: model.to_string(),
            quota: quota_summary(Some(window)),
        });
    }
    let args = warmup_exec_args(model);
    match run_request(args).await {
        Err(error) => Ok(CodexWarmupOutcome::RequestFailed(format!("{error:#}"))),
        Ok(0) => {
            let after = five_hour_window(
                query_usage()
                    .await
                    .context("Warmup executed but quota readback failed")?,
            )?;
            classify_warmup_quota(before.as_ref(), after.as_ref(), model)
        }
        Ok(code) => Ok(CodexWarmupOutcome::RequestFailed(format!(
            "Codex warmup exec exited with code {code}"
        ))),
    }
}

fn warmup_exec_args(model: &str) -> Vec<String> {
    vec![
        "exec".to_string(),
        "--model".to_string(),
        model.to_string(),
        "--effort".to_string(),
        CODEX_WARMUP_REASONING_EFFORT.to_string(),
        CODEX_WARMUP_PROMPT.to_string(),
    ]
}

fn five_hour_window(
    (usage, observed_at): (crate::agent::dto::CodexUsageResponse, DateTime<Utc>),
) -> Result<Option<crate::model::QuotaWindow>> {
    let windows = usage.parse_quota_windows_at(observed_at);
    if windows.is_empty() {
        bail!("Codex usage response contains no valid quota windows");
    }
    Ok(windows
        .into_iter()
        .find(|window| window.window_type == "5h"))
}

fn is_5h_window_counting_down(window: &crate::model::QuotaWindow) -> bool {
    window.reset_after_seconds.is_some_and(|seconds| {
        seconds > 0 && (seconds < super::dto::FIVE_HOUR_SECONDS || window.used_percent > 0.0)
    })
}

fn classify_warmup_quota(
    before_window: Option<&crate::model::QuotaWindow>,
    after_window: Option<&crate::model::QuotaWindow>,
    model: &str,
) -> Result<CodexWarmupOutcome> {
    let before_text = quota_summary(before_window);
    let after_text = quota_summary(after_window);
    let changed = match (before_window, after_window) {
        (None, None) => false,
        (None, Some(_)) | (Some(_), None) => true,
        (Some(before), Some(after)) => {
            let used_changed = before.used_percent != after.used_percent;
            let countdown_started =
                !is_5h_window_counting_down(before) && is_5h_window_counting_down(after);
            let reset_metadata_changed =
                match (before.reset_after_seconds, after.reset_after_seconds) {
                    (None, None) => false,
                    (Some(a), Some(b)) => (a <= 0 && b > 0) || b > a.saturating_add(300),
                    _ => true,
                };
            used_changed || countdown_started || reset_metadata_changed
        }
    };
    if changed {
        Ok(CodexWarmupOutcome::WindowChanged {
            model: model.to_string(),
            before: before_text,
            after: after_text,
        })
    } else {
        Ok(CodexWarmupOutcome::WindowUnchanged {
            model: model.to_string(),
            before: before_text,
            after: after_text,
        })
    }
}

fn quota_summary(window: Option<&crate::model::QuotaWindow>) -> String {
    window
        .map(|quota| {
            let reset = quota
                .reset_display_text()
                .unwrap_or_else(|| "reset unknown".to_string());
            format!(
                "{} window: {:.1}% remaining, {reset}",
                quota.display_label, quota.remaining_percent
            )
        })
        .unwrap_or_else(|| "no 5h window".to_string())
}

fn display_account(account: &Account) -> String {
    account
        .alias
        .clone()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| account.email.clone())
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

pub(super) fn matches_account(raw: &[u8], key: &str) -> bool {
    CredentialSnapshot::parse(raw, None).is_ok_and(|snapshot| {
        let identity = snapshot.identity;
        key == format!("codex:{}:{}", identity.account_id, identity.user_id)
    })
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
        let id_user = id.as_ref().and_then(|v| v.user_id.as_deref());
        // 仅在两份 token 都缺少用户 claim 时使用旧版 sub，身份冲突必须拒绝。
        let user_id = if access.user_id.is_some() || id_user.is_some() {
            merge_required_claim("ChatGPT user id", access.user_id.as_deref(), id_user, None)?
        } else {
            merge_required_claim(
                "ChatGPT user identity",
                access.sub.as_deref(),
                id.as_ref().and_then(|v| v.sub.as_deref()),
                None,
            )?
        };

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

fn ensure_refresh_storage(crypto: &dyn CryptoProvider) -> Result<()> {
    probe_provider_write(crypto, b"agent-switch isolated refresh storage probe")
        .context("Cannot write with the current credential store; check the system credential store, AGS_KEY, or plain configuration")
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
            fs::create_dir_all(&lock_dir).with_context(|| {
                format!(
                    "Failed to create refresh lock directory: {}",
                    lock_dir.display()
                )
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&lock_dir, fs::Permissions::from_mode(0o700)).with_context(
                    || {
                        format!(
                            "Failed to set refresh lock directory permissions: {}",
                            lock_dir.display()
                        )
                    },
                )?;
            }
            let mut options = OpenOptions::new();
            options.read(true).write(true).create(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
                options.custom_flags(libc::O_NOFOLLOW);
            }
            let file = options.open(&lock_path).with_context(|| {
                format!(
                    "Failed to open account refresh lock: {}",
                    lock_path.display()
                )
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .with_context(|| {
                        format!(
                            "Failed to set refresh lock permissions: {}",
                            lock_path.display()
                        )
                    })?;
            }
            file.lock().with_context(|| {
                format!(
                    "Failed to acquire account refresh lock: {}",
                    lock_path.display()
                )
            })?;
            Ok(file)
        })
        .await
        .map_err(|error| anyhow!("Refresh lock task failed: {error}"))??;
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
    borrowed_login: bool,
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
            borrowed_login: false,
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
        // 桌面登录由 Codex 管理，不能消耗其刷新令牌或回退到旧快照。
        if self.borrowed_login {
            bail!("Codex warmup returned 401 Unauthorized: current login expired or invalid; sign in again");
        }
        // 先记录发起刷新时看到的 access token，再串行化同账号刷新。
        // 若另一个所有者已在本进程或另一进程完成刷新，等待者会看到磁盘上的
        // 新 token 并直接采用，避免重复消耗 refresh token。
        let observed_access_token = self.state.lock().await.access_token.clone();
        let _refresh_gate = self.refresh_gate.lock().await;
        let _file_guard = RefreshFileLock::acquire(&self.store, &self.lock_key()).await?;

        let raw = self
            .store
            .read_account(&self.account.key, self.crypto)
            .context("Failed to read credentials for the account to refresh")?;
        let stored = CredentialSnapshot::parse(&raw, Some(&self.account))
            .context("Credentials for the account to refresh are invalid; please log in again")?;
        self.identity.ensure_same_principal(&stored.identity)?;

        if stored.access_token != observed_access_token {
            let mut state = self.state.lock().await;
            *state = stored;
            return Ok(state.refresh_result());
        }

        ensure_refresh_storage(self.crypto)
            .context("Could not confirm credential storage is writable before token refresh; refresh token was not sent")?;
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
            return Err(error.context("Refreshed tokens could not be written to credential storage; please log in again and re-add the account"));
        }
        let on_disk_ciphertext = self
            .store
            .read_account_ciphertext(&self.account.key)
            .context(
            "Could not read credential frame after writing refreshed tokens; please log in again",
        )?;
        verify_provider_frame(&on_disk_ciphertext, self.crypto).context(
            "Refreshed token frame does not match the current storage engine; please log in again",
        )?;
        let on_disk = self
            .store
            .read_account(&self.account.key, self.crypto)
            .context("Verification after writing refreshed tokens failed; please log in again")?;
        let on_disk_snapshot = CredentialSnapshot::parse(&on_disk, Some(&self.account)).context(
            "Format verification after writing refreshed tokens failed; please log in again",
        )?;
        let expected_raw: Value = serde_json::from_slice(&raw_next)
            .context("Failed to serialize refreshed credential baseline; please log in again")?;
        let actual_raw: Value = serde_json::from_slice(&on_disk).context(
            "Failed to verify on-disk format of refreshed credentials; please log in again",
        )?;
        if actual_raw != expected_raw || on_disk_snapshot.access_token != next.access_token {
            bail!("Verification after writing refreshed tokens did not match; please log in again");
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
        .map_err(|_| anyhow!("Failed to initialize token refresh HTTP client"))?;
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
        .map_err(|_| anyhow!("Token refresh request failed (network or timeout)"))?;
    let status = response.status();
    if !status.is_success() {
        if matches!(status.as_u16(), 400 | 401) {
            bail!("refresh token is expired or revoked; please log in again (`ags codex add`)");
        }
        bail!(
            "Token refresh endpoint returned HTTP {}; retry later or log in again",
            status.as_u16()
        );
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_REFRESH_RESPONSE_BYTES as u64)
    {
        bail!("Token refresh response is too large; rejected");
    }
    let mut response = response;
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow!("Failed to read token refresh response"))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_REFRESH_RESPONSE_BYTES {
            bail!("Token refresh response is too large; rejected");
        }
        body.extend_from_slice(&chunk);
    }
    let parsed: OAuthRefreshResponse = serde_json::from_slice(&body)
        .map_err(|_| anyhow!("Invalid token refresh response format; please log in again"))?;

    if let Some(token_type) = parsed.token_type.as_deref() {
        if !token_type.eq_ignore_ascii_case("bearer") {
            bail!("Token refresh response returned an unsupported token type");
        }
    }
    if parsed.expires_in == Some(0) {
        bail!("Token refresh response returned an invalid lifetime; please log in again");
    }
    if let Some(access) = parsed.access_token.as_deref() {
        if access.trim() == previous_access_token {
            bail!("Token refresh response did not return a new access token; please log in again");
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
        .context("Token refresh response is missing access_token")?;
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
        bail!("Token refresh did not produce a new access token; please log in again");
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
            bail!("Saved Codex token account_id does not match identity; please log in again");
        }
    } else {
        tokens.insert("account_id".to_string(), json!(current.identity.account_id));
    }
    if let Some(existing_owner) = tokens.get("login_owner_id").and_then(Value::as_str) {
        if !existing_owner.is_empty() && existing_owner != current.identity.user_id {
            bail!("Saved Codex token login_owner_id does not match identity; please log in again");
        }
    }

    let raw_next = serde_json::to_vec(&raw)
        .map_err(|_| anyhow!("Failed to serialize refreshed credentials"))?;
    let mut next = CredentialSnapshot::parse(&raw_next, Some(account))
        .context("Refreshed credential format verification failed; please log in again")?;
    current.identity.ensure_same_principal(&next.identity)?;
    if next.identity.plan_type.is_none() {
        next.identity.plan_type = current.identity.plan_type.clone();
    }
    if next.identity.email.is_none() {
        next.identity.email = current.identity.email.clone();
    }
    if next.access_token != access_token {
        bail!("Refreshed credential verification did not match; please log in again");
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
            .context("Failed to check Codex app-server running state")?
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
        fs::create_dir_all(&base).with_context(|| {
            format!(
                "Failed to create local IPC temp directory: {}",
                base.display()
            )
        })?;
        let dir = tempfile::Builder::new()
            .prefix("ags-cx-")
            .tempdir_in(&base)
            .with_context(|| {
                format!(
                    "Failed to create isolated IPC directory: {}",
                    base.display()
                )
            })?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))
            .context("Failed to set isolated IPC directory permissions")?;
        let path = dir.path().join("s");
        if path.as_os_str().as_encoded_bytes().len() >= 104 {
            bail!(
                "Local Unix socket path is too long (must be under 104 bytes): {}",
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
        .arg("--remote")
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
async fn handle_refresh_request(
    coding: &mut Rpc,
    coordinator: &RefreshCoordinator<'_>,
    frame: Value,
) -> Result<()> {
    let id = request_id(&frame)?;
    let result = timeout(REFRESH_DEADLINE, coordinator.refresh(&frame["params"]))
        .await
        .map_err(|_| anyhow!("Token refresh timed out; please log in again and re-add the account"))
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
            Err(error.context(
                "Codex credential refresh failed; please log in again and re-add the account",
            ))
        }
    }
}

#[cfg(unix)]
async fn initialize_coding(
    coding: &mut Rpc,
    coordinator: &RefreshCoordinator<'_>,
    params: Value,
) -> Result<Value> {
    let initialized = coding.initialize(params).await?;
    let login_params = coordinator.login_params().await;
    let login = coding.request("account/login/start", login_params).await?;
    if login["type"].as_str() != Some("chatgptAuthTokens") {
        bail!("Codex app-server did not accept isolated ChatGPT credentials");
    }
    Ok(initialized)
}

#[cfg(unix)]
struct PendingClientRequest {
    original_id: Value,
}

#[cfg(unix)]
async fn run_bridge_loop(
    mut socket: UiSocket,
    coding: &mut Rpc,
    coordinator: &RefreshCoordinator<'_>,
) -> Result<()> {
    let mut client_requests: HashMap<String, PendingClientRequest> = HashMap::new();
    let mut server_requests: HashSet<String> = HashSet::new();
    loop {
        tokio::select! {
            frame = read_ui(&mut socket) => {
                let Some(frame) = frame? else { return Ok(()); };
                let mut frame = frame;
                if frame.get("method").is_some() && frame.get("id").is_some() {
                    let original_id = request_id(&frame)?;
                    let upstream_id = coding.next_id();
                    client_requests.insert(
                        upstream_id.to_string(),
                        PendingClientRequest { original_id },
                    );
                    frame["id"] = upstream_id;
                    coding.send(frame).await?;
                } else if frame.get("method").is_some() {
                    coding.send(frame).await?;
                } else {
                    let id = request_id(&frame)?;
                    if server_requests.remove(&id.to_string()) {
                        coding.send(frame).await?;
                    }
                }
            }
            frame = coding.recv() => {
                let mut frame = frame?;
                if let Some(method) = frame.get("method").and_then(Value::as_str) {
                    if method == "account/chatgptAuthTokens/refresh" {
                        handle_refresh_request(coding, coordinator, frame).await?;
                        continue;
                    }
                    if frame.get("id").is_some() {
                        let id = request_id(&frame)?;
                        server_requests.insert(id.to_string());
                    }
                    if method == "serverRequest/resolved" {
                        if let Some(request_id) = frame["params"].get("requestId") {
                            server_requests.remove(&request_id.to_string());
                        }
                    }
                    write_ui(&mut socket, frame).await?;
                } else {
                    let id = request_id(&frame)?;
                    let pending = client_requests
                        .remove(&id.to_string())
                        .ok_or_else(|| anyhow!("unknown app-server response ID"))?;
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
    let startup = initialize_coding(coding, coordinator, params).await;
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
            return Err(error.context("Failed to initialize isolated Codex session"));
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
        Ok(Err(error)) => Err(anyhow!("Failed to wait for Codex TUI exit: {error}")),
        Err(_) => {
            let _ = tui.kill().await;
            let status = timeout(SHUTDOWN_TIMEOUT, tui.wait())
                .await
                .map_err(|_| anyhow!("Timed out cleaning up Codex TUI exit"))?
                .map_err(|error| anyhow!("Failed to wait for Codex TUI exit: {error}"))?;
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
            "Failed to create Unix socket for isolated Codex session: {}",
            private_socket.path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&private_socket.path, fs::Permissions::from_mode(0o600))
            .context("Failed to set isolated Unix socket permissions")?;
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
                "Codex app-server exited before the TUI connected to the isolated session ({status})"
            ));
        }
        match tui.try_wait() {
            Ok(Some(status)) => {
                let _ = coding.shutdown().await;
                return Err(anyhow!(
                    "Codex TUI exited before connecting to the isolated session ({})",
                    status
                        .code()
                        .map_or_else(|| status.to_string(), |code| format!("exit code {code}"))
                ));
            }
            Ok(None) => {}
            Err(error) => {
                let _ = wait_or_kill_tui(&mut tui, true).await;
                let _ = coding.shutdown().await;
                return Err(anyhow!("Failed to check Codex TUI running state: {error}"));
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break Err(anyhow!(
                "Codex TUI did not connect to the isolated session within the time limit"
            ));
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
            return Err(anyhow!("Codex TUI IPC WebSocket handshake failed"));
        }
        Err(_) => {
            let _ = wait_or_kill_tui(&mut tui, true).await;
            let _ = coding.shutdown().await;
            return Err(anyhow!("Codex TUI IPC WebSocket handshake timed out"));
        }
    };

    let bridge_result = run_bridge(socket, &mut coding, coordinator).await;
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
        "Running Codex with an isolated account currently requires Unix domain sockets (macOS/Linux); Windows is not yet verified and will not fall back to plaintext or a global switch"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::dto::{CodexQuotaWindowDto, CodexRateLimit, CodexUsageResponse};
    use crate::crypto::env::EnvCryptoProvider;
    use crate::vault::{classify_snapshot, Account, Registry, SnapshotFrame, Store};
    use std::collections::HashMap;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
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

    fn synthetic_warmup_usage(
        used_percent: f64,
        reset_after_seconds: Option<i64>,
    ) -> (CodexUsageResponse, DateTime<Utc>) {
        (
            CodexUsageResponse {
                rate_limit: Some(CodexRateLimit {
                    primary_window: Some(CodexQuotaWindowDto {
                        used_percent: Some(used_percent),
                        limit_window_seconds: Some(18_000),
                        window_seconds: None,
                        reset_after_seconds,
                        reset_at: None,
                    }),
                    secondary_window: None,
                }),
                ..CodexUsageResponse::default()
            },
            Utc::now(),
        )
    }

    #[test]
    fn warmup_uses_absolute_reset_from_the_same_usage_window() {
        let observed_at = DateTime::parse_from_rfc3339("2027-01-01T15:55:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let reset_at = observed_at + chrono::Duration::seconds(630);
        let usage = CodexUsageResponse {
            rate_limit: Some(CodexRateLimit {
                primary_window: Some(CodexQuotaWindowDto {
                    used_percent: Some(20.0),
                    limit_window_seconds: Some(18_000),
                    reset_at: Some(reset_at.timestamp()),
                    ..CodexQuotaWindowDto::default()
                }),
                secondary_window: None,
            }),
            ..CodexUsageResponse::default()
        };
        let displayed = usage.parse_quota_windows_at(observed_at).remove(0);
        let window = five_hour_window((usage, observed_at)).unwrap().unwrap();
        assert_eq!(window, displayed);
        assert_eq!(window.reset_after_seconds, Some(630));
        assert!(is_5h_window_counting_down(&window));
        let plus_eight = chrono::FixedOffset::east_opt(8 * 3600).unwrap();
        assert_eq!(
            window
                .reset_display_text_in_timezone(&plus_eight)
                .as_deref(),
            Some("resets at 2027-01-02 00:05:30")
        );
    }

    #[tokio::test]
    async fn warmup_and_usage_share_verified_login_and_reject_failed_preflight() {
        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().join("codex"));
        let crypto = EnvCryptoProvider::with_explicit_key(Some("synthetic-warmup-key"));
        let agent = CodexAgent::with_home(dir.path().to_owned());
        let email = "synthetic@example.invalid";
        let key = "codex:workspace:user";
        let registry = Registry {
            active: Some(key.into()),
            accounts: vec![synthetic_account(key, email)],
            ..Registry::default()
        };
        store.save_registry(&registry).unwrap();
        let old = synthetic_jwt("workspace", "user", email, "team");
        let saved = synthetic_snapshot("workspace", "user", email, "team", &old, "old");
        store.write_account(key, &saved, &crypto).unwrap();
        let fresh = synthetic_jwt_with_signature("workspace", "user", email, "team", "fresh");
        let current = synthetic_snapshot("workspace", "user", email, "team", &fresh, "current");
        fs::write(agent.auth_path(), &current).unwrap();
        assert!(agent
            .current_for_account(key, Some("codex:other:user"))
            .is_none());
        assert!(agent
            .current_for_account("codex:other:user", Some("codex:other:user"))
            .is_none());

        let mixed = synthetic_snapshot("workspace", "other", email, "team", &fresh, "current");
        assert!(!matches_account(&mixed, key));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/usage", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for (status, reset, expected) in [
                (200, 18000, &fresh),
                (200, 18000, &fresh),
                (200, 17990, &fresh),
                (401, 0, &fresh),
                (429, 0, &fresh),
                (200, 3600, &old),
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(&mut socket);
                let mut headers = String::new();
                while !headers.ends_with("\r\n\r\n") {
                    assert!(reader.read_line(&mut headers).await.unwrap() > 0);
                }
                assert!(headers.contains(&format!("Bearer {expected}")));
                assert!(headers
                    .to_ascii_lowercase()
                    .contains("chatgpt-account-id: workspace"));
                let body = json!({"rate_limit":{"primary_window":{
                    "limit_window_seconds":18000, "used_percent":0, "reset_after_seconds":reset
                }}});
                write_http_response(&mut socket, status, "mock", &body.to_string()).await;
            }
        });
        let report = agent
            .collect_usage_at(&store, &crypto, &endpoint)
            .await
            .unwrap();
        assert!(report.accounts[0].error.is_none());
        let outcome = warmup_with_agent(
            &store,
            &crypto,
            "synthetic",
            "test",
            async |account, _, login| {
                assert_eq!(account.key, key);
                assert!(login == Some(current.as_slice()));
                Ok(0)
            },
            &agent,
            &endpoint,
        )
        .await
        .unwrap();
        assert!(matches!(outcome, CodexWarmupOutcome::WindowChanged { .. }));
        for status in ["401", "429"] {
            let error = warmup_with_agent(
                &store,
                &crypto,
                key,
                "test",
                async |_, _, _| panic!("failed quota read must stop before exec"),
                &agent,
                &endpoint,
            )
            .await
            .unwrap_err();
            assert!(format!("{error:#}").contains(status));
        }
        assert_eq!(store.load_registry().unwrap(), registry);
        // 当前文件仍匹配，但目标已非 active，只能使用保存的独立凭据。
        store
            .save_registry(&Registry {
                active: None,
                ..registry
            })
            .unwrap();
        let outcome = warmup_with_agent(
            &store,
            &crypto,
            key,
            "test",
            async |_, _, _| panic!("active window must skip exec"),
            &agent,
            &endpoint,
        )
        .await
        .unwrap();
        assert!(matches!(
            outcome,
            CodexWarmupOutcome::WindowAlreadyActive { .. }
        ));
        server.await.unwrap();
        assert!(store.read_account(key, &crypto).unwrap() == saved);
        assert!(fs::read(agent.auth_path()).unwrap() == current);
    }

    #[tokio::test]
    async fn warmup_rejects_empty_windows_before_running() {
        let calls = Arc::new(AtomicUsize::new(0));
        let request_calls = Arc::clone(&calls);
        let result = warmup_codex_account_isolated(
            "gpt-test",
            || async {
                Ok((
                    CodexUsageResponse {
                        rate_limit: Some(CodexRateLimit {
                            primary_window: Some(CodexQuotaWindowDto::default()),
                            secondary_window: None,
                        }),
                        ..CodexUsageResponse::default()
                    },
                    Utc::now(),
                ))
            },
            move |_| {
                request_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok(0) }
            },
        )
        .await;
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("no valid quota windows"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn warmup_allows_weekly_only_and_finds_secondary_five_hour_window() {
        let weekly = CodexQuotaWindowDto {
            used_percent: Some(30.0),
            window_seconds: Some(604_800),
            ..CodexQuotaWindowDto::default()
        };
        let five_hour = CodexQuotaWindowDto {
            used_percent: Some(25.5),
            window_seconds: Some(18_000),
            reset_after_seconds: Some(3_600),
            ..CodexQuotaWindowDto::default()
        };
        let usage = CodexUsageResponse {
            rate_limit: Some(CodexRateLimit {
                primary_window: Some(weekly.clone()),
                secondary_window: Some(five_hour),
            }),
            ..CodexUsageResponse::default()
        };
        let display = usage.parse_quota_windows();
        let outcome = warmup_codex_account_isolated(
            "gpt-test",
            move || {
                let usage = usage.clone();
                async move { Ok((usage, Utc::now())) }
            },
            |_| async { panic!("active window must skip request") },
        )
        .await
        .unwrap();
        match outcome {
            CodexWarmupOutcome::WindowAlreadyActive { quota, .. } => {
                assert!(quota.contains(&format!("{:.1}% remaining", display[0].remaining_percent)));
                assert!(quota.contains(display[0].resets_in_text.as_deref().unwrap()));
            }
            other => panic!("unexpected outcome: {other:?}"),
        }

        let weekly_usage = CodexUsageResponse {
            rate_limit: Some(CodexRateLimit {
                primary_window: Some(weekly),
                secondary_window: None,
            }),
            ..CodexUsageResponse::default()
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let request_calls = Arc::clone(&calls);
        let outcome = warmup_codex_account_isolated(
            "gpt-test",
            move || {
                let usage = weekly_usage.clone();
                async move { Ok((usage, Utc::now())) }
            },
            move |_| {
                request_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok(0) }
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            outcome,
            CodexWarmupOutcome::WindowUnchanged { .. }
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn warmup_uses_one_isolated_exec_and_reports_changed_window() {
        let usage_calls = Arc::new(AtomicUsize::new(0));
        let invocation = Arc::new(Mutex::new(None));
        let query_calls = Arc::clone(&usage_calls);
        let captured_invocation = Arc::clone(&invocation);

        let outcome = warmup_codex_account_isolated(
            "gpt-test",
            move || {
                let call = query_calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    Ok(if call == 0 {
                        synthetic_warmup_usage(0.0, None)
                    } else {
                        synthetic_warmup_usage(0.05, Some(17_990))
                    })
                }
            },
            move |args| {
                *captured_invocation.lock().unwrap() = Some(args);
                async move { Ok(0) }
            },
        )
        .await
        .unwrap();

        assert!(matches!(
            outcome,
            CodexWarmupOutcome::WindowChanged { model, .. } if model == "gpt-test"
        ));
        assert_eq!(usage_calls.load(Ordering::SeqCst), 2);

        let args = invocation.lock().unwrap().clone().unwrap();
        assert_eq!(args.first().map(String::as_str), Some("exec"));
        assert_eq!(args.last().map(String::as_str), Some("Hello World"));
        assert!(args.windows(2).any(|pair| pair == ["--model", "gpt-test"]));
        assert!(args.windows(2).any(|pair| pair == ["--effort", "low"]));
        assert!(!args.iter().any(|arg| arg == "--web-search"));
        assert!(!args.iter().any(|arg| arg == "--no-subagents"));
        assert!(!args.iter().any(|arg| arg == "--service-tier"));
        assert!(!args.iter().any(|arg| arg == "--reasoning-summary"));
        assert!(!args.iter().any(|arg| arg == "--ephemeral"));
        assert!(!args.iter().any(|arg| arg == "--sandbox"));
        assert!(!args
            .iter()
            .any(|arg| arg == "-p" || arg == "--profile" || arg == "resume"));
    }

    #[tokio::test]
    async fn warmup_reports_unchanged_window_after_success() {
        let usage = synthetic_warmup_usage(25.0, None);

        let outcome = warmup_codex_account_isolated(
            "gpt-test",
            move || {
                let usage = usage.clone();
                async move { Ok(usage) }
            },
            |_| async { Ok(0) },
        )
        .await
        .unwrap();

        assert!(matches!(
            outcome,
            CodexWarmupOutcome::WindowUnchanged { .. }
        ));
    }

    #[tokio::test]
    async fn warmup_skips_an_already_counting_down_window() {
        let usage_calls = Arc::new(AtomicUsize::new(0));
        let run_calls = Arc::new(AtomicUsize::new(0));
        let query_calls = Arc::clone(&usage_calls);
        let request_calls = Arc::clone(&run_calls);

        let outcome = warmup_codex_account_isolated(
            "gpt-test",
            move || {
                query_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok(synthetic_warmup_usage(25.0, Some(3_600))) }
            },
            move |_| {
                request_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok(0) }
            },
        )
        .await
        .unwrap();

        assert!(matches!(
            outcome,
            CodexWarmupOutcome::WindowAlreadyActive { model, .. } if model == "gpt-test"
        ));
        assert_eq!(usage_calls.load(Ordering::SeqCst), 1);
        assert_eq!(run_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn warmup_triggers_a_fresh_full_length_window() {
        let usage_calls = Arc::new(AtomicUsize::new(0));
        let run_calls = Arc::new(AtomicUsize::new(0));
        let query_calls = Arc::clone(&usage_calls);
        let request_calls = Arc::clone(&run_calls);

        let outcome = warmup_codex_account_isolated(
            "gpt-test",
            move || {
                let call = query_calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    Ok(if call == 0 {
                        synthetic_warmup_usage(0.0, Some(18_000))
                    } else {
                        synthetic_warmup_usage(0.0, Some(17_990))
                    })
                }
            },
            move |_| {
                request_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok(0) }
            },
        )
        .await
        .unwrap();

        assert!(matches!(
            outcome,
            CodexWarmupOutcome::WindowChanged { model, .. } if model == "gpt-test"
        ));
        assert_eq!(usage_calls.load(Ordering::SeqCst), 2);
        assert_eq!(run_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn warmup_request_failure_is_not_reported_as_unchanged_quota() {
        let usage_calls = Arc::new(AtomicUsize::new(0));
        let query_calls = Arc::clone(&usage_calls);

        let outcome = warmup_codex_account_isolated(
            "gpt-test",
            move || {
                query_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok(synthetic_warmup_usage(25.0, None)) }
            },
            |_| async { Ok(1) },
        )
        .await
        .unwrap();

        assert!(matches!(
            outcome,
            CodexWarmupOutcome::RequestFailed(error) if error.contains("exited with code 1")
        ));
        assert_eq!(usage_calls.load(Ordering::SeqCst), 1);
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
    fn credential_snapshot_describes_personal_identity() {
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
        assert!(args.iter().any(|arg| arg == "app-server"));
        assert!(args.iter().any(|arg| arg == "--stdio"));

        let coding_env: HashMap<_, _> = coding_std.get_envs().collect();
        assert_eq!(
            coding_env.get(std::ffi::OsStr::new("CODEX_HOME")),
            Some(&Some(codex_home.as_os_str()))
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
        assert!(!tui_args
            .iter()
            .any(|arg| arg == "cli_auth_credentials_store=\"ephemeral\""));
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
    ) {
        let initialize = peer_expect(reader).await;
        assert_eq!(initialize["method"], "initialize");
        assert_eq!(initialize["params"]["clientInfo"]["name"], "codex-tui");
        assert_eq!(initialize["params"]["capabilities"]["other"], true);
        assert!(initialize["params"]["capabilities"]["experimentalApi"].is_null());
        peer_send(
            writer,
            json!({"id": initialize["id"], "result": {"userAgent": "synthetic-app-server"}}),
        )
        .await;

        let initialized = peer_expect(reader).await;
        assert_eq!(initialized["method"], "initialized");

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
    }

    struct SyntheticRefreshFixture {
        _dir: tempfile::TempDir,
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
            _dir: dir,
            store,
            account,
            snapshot,
            old_access,
            new_access,
            refresh_token,
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bridge_forwards_tui_requests_and_injects_only_authentication() {
        let fixture = synthetic_refresh_fixture();
        let crypto = EnvCryptoProvider::with_explicit_key(Some("synthetic-refresh-key"));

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
        let forwarded = vec![
            (
                2,
                "thread/list",
                json!({"limit": 5, "currentAccountOnly": false}),
            ),
            (3, "account/logout", json!({})),
            (
                4,
                "config/value/write",
                json!({"keyPath": "model_provider", "value": "other", "mergeStrategy": "replace"}),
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
            (
                10,
                "thread/resume",
                json!({"threadId": "foreign", "includeTurns": true}),
            ),
            (
                11,
                "thread/fork",
                json!({"threadId": "matching", "path": "/synthetic/other.jsonl"}),
            ),
            (
                12,
                "thread/read",
                json!({"threadId": "foreign", "includeTurns": true}),
            ),
            (
                13,
                "thread/turns/list",
                json!({"threadId": "matching", "limit": 10}),
            ),
            (14, "account/read", json!({})),
        ];
        let forwarded_for_ui = forwarded.clone();
        let ui_task = tokio::spawn(async move {
            ui_initialize(&mut ui).await;

            let approval = ui_recv(&mut ui).await;
            assert_eq!(approval["id"], 41);
            assert_eq!(approval["method"], "synthetic/approval");
            ui_send(&mut ui, json!({"id": 41, "result": {"approved": true}})).await;

            for (id, method, params) in forwarded_for_ui {
                ui_send(
                    &mut ui,
                    json!({"id": id, "method": method, "params": params}),
                )
                .await;
                let response = ui_recv(&mut ui).await;
                assert_eq!(response["id"], id);
                assert_eq!(response["result"]["ok"], true);
                assert!(!response.to_string().contains(&access_token));
            }
            ui.close(None).await.unwrap();
        });

        let peer = async {
            accept_isolated_startup(
                &mut server_lines,
                &mut server_write,
                &fixture.old_access,
                "synthetic-account",
                "team",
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

            // 桥接层不读取、过滤或改写 TUI 的 thread/config/account 请求。
            for (_, method, expected_params) in forwarded {
                let request = peer_expect(&mut server_lines).await;
                assert_eq!(request["method"], method);
                assert_eq!(request["params"], expected_params);
                peer_send(
                    &mut server_write,
                    json!({"id": request["id"], "result": {"ok": true}}),
                )
                .await;
            }
        };

        let (bridge_result, ()) =
            tokio::join!(run_bridge(bridge_socket, &mut coding, &coordinator), peer);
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

        let (bridge_result, ()) =
            tokio::join!(run_bridge(bridge_socket, &mut coding, &coordinator), peer);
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
            "Concurrent refresh must send only one request to the endpoint"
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
    async fn explicit_plain_storage_refreshes_with_agsplain_frame() {
        use tokio::net::TcpListener;

        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().join("codex"));
        let crypto = crate::crypto::plain::PlaintextCryptoProvider;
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
            "synthetic-signature-plain-refresh",
        );
        let raw = synthetic_snapshot(
            "synthetic-account",
            "synthetic-user",
            "synthetic@example.invalid",
            "team",
            &old_access,
            "synthetic-plain-refresh-token",
        );
        store.write_account(&account.key, &raw, &crypto).unwrap();
        let snapshot = CredentialSnapshot::parse(&raw, Some(&account)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let response_access_token = new_access.clone();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let body = read_http_body(&mut socket).await;
            let request: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(request["refresh_token"], "synthetic-plain-refresh-token");
            let response_body = serde_json::to_string(&json!({
                "access_token": response_access_token,
                "refresh_token": "synthetic-plain-new-refresh",
                "token_type": "Bearer",
                "expires_in": 3600
            }))
            .unwrap();
            write_http_response(&mut socket, 200, "OK", &response_body).await;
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
        let result = coordinator
            .refresh(&json!({"reason": "unauthorized", "previousAccountId": "synthetic-account"}))
            .await
            .unwrap();
        assert_eq!(result["accessToken"], new_access);
        server.await.unwrap();

        let ciphertext = store.read_account_ciphertext(&account.key).unwrap();
        assert_eq!(classify_snapshot(&ciphertext), SnapshotFrame::Plaintext);
        assert!(ciphertext.starts_with(b"AGSPLAIN"));
        let stored = CredentialSnapshot::parse(
            &store.read_account(&account.key, &crypto).unwrap(),
            Some(&account),
        )
        .unwrap();
        assert_eq!(stored.access_token, new_access);
        assert_eq!(
            stored.refresh_token.as_deref(),
            Some("synthetic-plain-new-refresh")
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
        assert!(
            message.contains("log in again"),
            "unexpected error: {message}"
        );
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
