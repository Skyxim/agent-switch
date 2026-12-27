//! 在临时隔离的 `CODEX_HOME` 中调用官方 Codex 登录，并按当前存储引擎保存凭据。
//!
//! 本模块不实现 OAuth 协议，也不读取默认 `~/.codex/auth.json`。官方登录
//! 完成后只读取临时目录中的认证材料，经现有账号识别与快照流程保存；
//! 临时环境以及任何失败路径上的明文认证文件都会被清理。

use crate::agent::CodexAgent;
use crate::crypto::CryptoProvider;
use crate::util::atomic_write;
use crate::vault::{probe_provider_write, verify_provider_frame, Account, Store};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde_json::Value;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::Command;

const LOGIN_HOME_PREFIX: &str = "ags-codex-login-";
const MAX_AUTH_FILE_BYTES: u64 = 1024 * 1024;
const LOGIN_STORAGE_PROBE: &[u8] = b"agent-switch codex login encrypted storage probe";

/// 登录结果的公开摘要。`Account` 仅包含账号识别信息，不包含 token。
#[derive(Debug, Clone)]
pub struct CodexLoginReport {
    pub account: Account,
    pub updated: bool,
}

/// 可注入的登录运行配置，供嵌入与测试使用；CLI 不暴露这些字段。
#[derive(Debug, Clone)]
pub struct CodexLoginOptions {
    pub codex_executable: PathBuf,
    pub working_dir: Option<PathBuf>,
    pub temp_parent: Option<PathBuf>,
}

impl Default for CodexLoginOptions {
    fn default() -> Self {
        Self {
            codex_executable: PathBuf::from("codex"),
            working_dir: None,
            temp_parent: None,
        }
    }
}

/// 使用官方 Codex CLI 登录一个新账号，并保存到 AGS 凭据存储。
///
/// 已存在的同一 ChatGPT 身份默认替换并原子保存。
/// 无论成功、失败还是取消，都不会修改默认 `CODEX_HOME`、桌面登录或 registry
/// 的 active 身份（仅在空注册表首次登录时保持 active 为空）。
pub async fn login_codex_account(
    store: &Store,
    crypto: &dyn CryptoProvider,
    alias: Option<&str>,
    device_auth: bool,
) -> Result<CodexLoginReport> {
    login_codex_account_with_options(
        store,
        crypto,
        alias,
        device_auth,
        CodexLoginOptions::default(),
    )
    .await
}

/// 带可注入运行选项的登录入口；生产入口固定使用上面的默认值。
pub async fn login_codex_account_with_options(
    store: &Store,
    crypto: &dyn CryptoProvider,
    alias: Option<&str>,
    device_auth: bool,
    options: CodexLoginOptions,
) -> Result<CodexLoginReport> {
    validate_alias(alias)?;
    // 在启动官方登录前确认目标存储确实可写，避免用户完成登录后才发现
    // 系统凭据库不可用或帧格式不匹配。
    ensure_storage_usable(crypto)?;

    let login_home = create_login_home(options.temp_parent.as_deref())?;
    let auth_path = login_home.path.join("auth.json");
    let login_result = run_official_login(&options, &login_home.path, device_auth).await;
    if let Err(error) = login_result {
        let cleanup = close_login_home(login_home.temp, &auth_path);
        return match cleanup {
            Ok(()) => Err(error),
            Err(cleanup_error) => Err(error.context(format!(
                "Official Codex login failed and cleaning up the temporary auth environment also failed: {cleanup_error}"
            ))),
        };
    }

    let auth_result = read_and_validate_login_auth(&auth_path);
    let cleanup_result = close_login_home(login_home.temp, &auth_path);
    let raw = match (auth_result, cleanup_result) {
        (Ok(raw), Ok(())) => raw,
        (Ok(_), Err(cleanup_error)) => {
            return Err(
                cleanup_error.context("Failed to clean up temporary Codex auth environment")
            );
        }
        (Err(error), Ok(())) => return Err(error),
        (Err(error), Err(cleanup_error)) => {
            return Err(error.context(format!(
                "Cleaning up temporary Codex auth environment also failed: {cleanup_error}"
            )));
        }
    };

    save_login_auth(store, crypto, alias, &raw)
}

struct LoginHome {
    temp: tempfile::TempDir,
    path: PathBuf,
}

fn create_login_home(parent: Option<&Path>) -> Result<LoginHome> {
    let parent = parent.map(Path::to_path_buf).unwrap_or_else(env::temp_dir);
    fs::create_dir_all(&parent).with_context(|| {
        format!(
            "Failed to prepare temporary auth environment parent directory: {}",
            parent.display()
        )
    })?;
    let temp = tempfile::Builder::new()
        .prefix(LOGIN_HOME_PREFIX)
        .tempdir_in(&parent)
        .with_context(|| {
            format!(
                "Failed to create isolated Codex login directory: {}",
                parent.display()
            )
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))
            .context("Failed to set isolated Codex login directory permissions")?;
    }
    let path = temp.path().to_path_buf();
    Ok(LoginHome { temp, path })
}

fn close_login_home(temp: tempfile::TempDir, auth_path: &Path) -> Result<()> {
    // 先移除认证文件，再移除整个临时目录；即使目录清理失败，也不主动
    // 保留可用的 auth.json。TempDir 的 Drop 仍作为异常路径的最终兜底。
    let remove_result = match fs::remove_file(auth_path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    };
    let close_result = temp.close();
    match (remove_result, close_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error).context("Failed to remove temporary Codex auth.json"),
        (Ok(()), Err(error)) => Err(error).context("Failed to remove temporary Codex login directory"),
        (Err(remove_error), Err(close_error)) => bail!(
            "Failed to remove temporary Codex auth.json ({remove_error}) and failed to remove temporary login directory ({close_error})"
        ),
    }
}

async fn run_official_login(
    options: &CodexLoginOptions,
    codex_home: &Path,
    device_auth: bool,
) -> Result<()> {
    let mut command = Command::new(&options.codex_executable);
    // 官方 CLI 可能读取这些变量作为认证或调试输入；全部移除，避免把 AGS
    // 密钥、用户环境中的 token 或外部认证配置带入隔离登录。
    for (name, _) in env::vars_os() {
        let name_text = name.to_string_lossy();
        let upper = name_text.to_ascii_uppercase();
        let sensitive = upper.starts_with("AGS_")
            || upper == "AGY_KEYRING_DATA"
            || upper.starts_with("OPENAI_")
            || upper == "RUST_LOG"
            || (upper.starts_with("CODEX_") && upper != "CODEX_CA_CERTIFICATE");
        if sensitive {
            command.env_remove(&name);
        }
    }
    command
        .env("CODEX_HOME", codex_home)
        .arg("-c")
        .arg("cli_auth_credentials_store=\"file\"")
        .arg("login");
    if device_auth {
        command.arg("--device-auth");
    }
    if let Some(working_dir) = &options.working_dir {
        command.current_dir(working_dir);
    }
    command
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);

    let mut child = command
        .spawn()
        .context("Failed to start official Codex login; make sure codex is on PATH")?;
    let child_pid = child.id();
    let status = tokio::select! {
        result = child.wait() => result.context("Failed to wait for official Codex login process")?,
        signal = tokio::signal::ctrl_c() => {
            signal.context("Failed to listen for cancellation signal")?;
            let _ = child.kill().await;
            let _ = child.wait().await;
            #[cfg(unix)]
            if let Some(pid) = child_pid {
                let _ = unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
            }
            bail!("Official Codex login was cancelled; local accounts were not modified");
        }
    };
    if !status.success() {
        let code = status
            .code()
            .map(|value| value.to_string())
            .unwrap_or_else(|| "signal".to_string());
        bail!("Official Codex login did not complete (exit status: {code}); local accounts were not modified");
    }
    Ok(())
}

fn read_and_validate_login_auth(path: &Path) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| "Isolated auth.json not found after official Codex login completed")?;
    if !metadata.file_type().is_file() {
        bail!("Official Codex login result is not a regular file; import refused");
    }
    if metadata.len() > MAX_AUTH_FILE_BYTES {
        bail!("Official Codex login result exceeds size limit; import refused");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .context("Failed to restrict temporary Codex auth.json permissions")?;
    }
    let raw = fs::read(path).context("Failed to read isolated Codex login result")?;
    validate_login_auth(&raw)?;
    Ok(raw)
}

fn validate_login_auth(raw: &[u8]) -> Result<()> {
    let value: Value = serde_json::from_slice(raw)
        .map_err(|_| anyhow::anyhow!("Codex login result is not valid JSON"))?;
    let object = value
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("Codex login result must be a JSON object"))?;
    if let Some(mode) = object.get("auth_mode").filter(|value| !value.is_null()) {
        let mode = mode
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("Codex login result has invalid auth_mode format"))?;
        if !mode.eq_ignore_ascii_case("chatgpt") {
            bail!("Only official ChatGPT OAuth login is supported; refused to import credentials with auth_mode='{mode}'");
        }
    }
    if object
        .get("OPENAI_API_KEY")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty())
    {
        bail!(
            "Only official ChatGPT OAuth login is supported; refused to import API Key credentials"
        );
    }
    let tokens = object
        .get("tokens")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("Codex login result is missing ChatGPT tokens"))?;
    for field in ["access_token", "refresh_token"] {
        let value = tokens
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| anyhow::anyhow!("Codex login result is missing {field}"))?;
        if value.len() > 128 * 1024 || value.contains(['\r', '\n', '\0']) {
            bail!("Codex login result has invalid {field} format");
        }
    }
    if let Some(id_token) = tokens.get("id_token").filter(|value| !value.is_null()) {
        let id_token = id_token
            .as_str()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| anyhow::anyhow!("Codex login result has invalid id_token format"))?;
        if id_token.len() > 128 * 1024 || id_token.contains(['\r', '\n', '\0']) {
            bail!("Codex login result has invalid id_token format");
        }
    }

    let (key, email, _, mode) = CodexAgent::parse_identity(raw)
        .map_err(|_| anyhow::anyhow!("Could not identify official Codex login account"))?;
    if mode.as_deref() != Some("oauth") {
        bail!("Official Codex login result is not ChatGPT OAuth credentials");
    }
    if key == "codex:api_key_user"
        || key == "codex:unknown_codex_user"
        || email == "api_key_user"
        || email == "unknown_codex_user"
    {
        bail!("Could not identify ChatGPT account identity from official Codex login result");
    }
    Ok(())
}

fn validate_alias(alias: Option<&str>) -> Result<()> {
    if let Some(alias) = alias {
        if alias.trim().is_empty() || alias.contains(['\r', '\n', '\0']) {
            bail!("Account alias cannot be empty or contain control characters");
        }
    }
    Ok(())
}

fn ensure_storage_usable(crypto: &dyn CryptoProvider) -> Result<()> {
    probe_provider_write(crypto, LOGIN_STORAGE_PROBE)
        .context("Cannot write with the current credential store; before logging in check the system credential store, AGS_KEY, or plain configuration")
}

fn save_login_auth(
    store: &Store,
    crypto: &dyn CryptoProvider,
    alias: Option<&str>,
    raw: &[u8],
) -> Result<CodexLoginReport> {
    let (key, email, plan, mode) = CodexAgent::parse_identity(raw)
        .map_err(|_| anyhow::anyhow!("Could not identify official Codex login account"))?;
    let mut registry = store
        .load_registry()
        .context("Failed to read Codex account registry")?;

    let account = Account {
        key: key.clone(),
        alias: alias.map(str::to_string),
        email: email.clone(),
        plan,
        mode,
        added_at: Utc::now(),
        updated_at: None,
    };
    let (updated_flag, changed_old_key) = registry.add_or_update(account);
    // 登录只导入账号，不切换全局 active；首次登录也保持 active 为空。
    let previous_registry = capture_registry(store)?;
    let previous_target = capture_snapshot(store, &key)?;
    let old_key = changed_old_key.filter(|old| old != &key);
    let previous_old = match &old_key {
        Some(old) => capture_snapshot(store, old)?,
        None => None,
    };

    let write_result = (|| -> Result<CodexLoginReport> {
        store
            .write_account(&key, raw, crypto)
            .context("Failed to save Codex login credentials")?;
        let stored = store
            .read_account_ciphertext(&key)
            .context("Failed to verify Codex login credential frame")?;
        verify_provider_frame(&stored, crypto).context(
            "Saved Codex login credential frame does not match the current storage engine",
        )?;
        let roundtrip = store
            .read_account(&key, crypto)
            .context("Failed to verify Codex login credential read")?;
        if roundtrip != raw {
            bail!("Codex login credential verification after write did not match");
        }
        store
            .save_registry(&registry)
            .context("Failed to save Codex account registry")?;
        if let Some(old_key) = old_key.as_deref() {
            store
                .delete_account(old_key)
                .context("Failed to clean up replaced old account snapshot")?;
        }
        let persisted = store
            .load_registry()
            .context("Failed to verify saved Codex account registry")?;
        let saved_index = persisted
            .find_by_key_or_email(&key, &email)
            .context("Newly saved Codex account not found in registry")?;
        Ok(CodexLoginReport {
            account: persisted.accounts[saved_index].clone(),
            updated: updated_flag,
        })
    })();
    match write_result {
        Ok(report) => Ok(report),
        Err(error) => {
            let rollback = rollback_login_save(
                store,
                &previous_registry,
                &key,
                previous_target.as_deref(),
                old_key.as_deref(),
                previous_old.as_deref(),
            );
            Err(finish_login_failure(error, rollback))
        }
    }
}

fn capture_registry(store: &Store) -> Result<Option<Vec<u8>>> {
    let path = store.registry_path();
    if !path.exists() {
        return Ok(None);
    }
    fs::read(&path).map(Some).with_context(|| {
        format!(
            "Failed to read Codex registry to roll back: {}",
            path.display()
        )
    })
}

fn capture_snapshot(store: &Store, key: &str) -> Result<Option<Vec<u8>>> {
    if !store.has_account(key) {
        return Ok(None);
    }
    store
        .read_account_ciphertext(key)
        .map(Some)
        .with_context(|| format!("Failed to read Codex account snapshot to roll back: {key}"))
}

fn rollback_login_save(
    store: &Store,
    previous_registry: &Option<Vec<u8>>,
    key: &str,
    previous_target: Option<&[u8]>,
    old_key: Option<&str>,
    previous_old: Option<&[u8]>,
) -> Result<()> {
    let mut errors = Vec::new();
    if let Err(error) = restore_snapshot(store, key, previous_target) {
        errors.push(format!("Failed to restore new account snapshot: {error}"));
    }
    if let Some(old_key) = old_key {
        if let Err(error) = restore_snapshot(store, old_key, previous_old) {
            errors.push(format!("Failed to restore old account snapshot: {error}"));
        }
    }
    let registry_path = store.registry_path();
    if let Err(error) = match previous_registry {
        Some(bytes) => atomic_write(&registry_path, bytes),
        None if registry_path.exists() => fs::remove_file(&registry_path).map_err(Into::into),
        None => Ok(()),
    } {
        errors.push(format!("Failed to restore account registry: {error}"));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        bail!(errors.join("; "))
    }
}

fn finish_login_failure(error: anyhow::Error, rollback: Result<()>) -> anyhow::Error {
    match rollback {
        Ok(()) => error,
        Err(rollback_error) => error.context(format!(
            "Codex login rollback failed; manual inspection of credential storage is required: {rollback_error}"
        )),
    }
}

fn restore_snapshot(store: &Store, key: &str, previous: Option<&[u8]>) -> Result<()> {
    match previous {
        Some(bytes) => store.write_account_ciphertext(key, bytes),
        None => store.delete_account(key),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::env::EnvCryptoProvider;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use serde_json::json;
    use tempfile::tempdir;

    fn synthetic_jwt(account_id: &str, user_id: &str, email: &str, plan: &str) -> String {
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
            "e30.{}.synthetic-signature",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
        )
    }

    fn synthetic_auth() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "auth_mode": "chatgpt",
            "tokens": {
                "access_token": synthetic_jwt(
                    "synthetic-account",
                    "synthetic-user",
                    "synthetic@example.invalid",
                    "team"
                ),
                "refresh_token": "synthetic-refresh-token-not-real",
                "id_token": synthetic_jwt(
                    "synthetic-account",
                    "synthetic-user",
                    "synthetic@example.invalid",
                    "team"
                ),
                "account_id": "synthetic-account",
            }
        }))
        .unwrap()
    }

    #[test]
    fn validates_chatgpt_oauth_and_rejects_api_key_or_incomplete_tokens() {
        validate_login_auth(&synthetic_auth()).unwrap();

        for invalid in [
            b"not-json".to_vec(),
            br#"{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic"}"#.to_vec(),
            br#"{"tokens":{"access_token":"synthetic"}}"#.to_vec(),
            br#"{"tokens":{"access_token":"","refresh_token":"synthetic"}}"#.to_vec(),
        ] {
            assert!(validate_login_auth(&invalid).is_err());
        }
    }

    #[test]
    fn save_replaces_existing_account_atomically() {
        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().join("codex"));
        let crypto = EnvCryptoProvider::with_explicit_key(Some("synthetic-key"));
        let raw = synthetic_auth();

        let first = save_login_auth(&store, &crypto, Some("work"), &raw).unwrap();
        assert!(!first.updated);
        assert!(store.load_registry().unwrap().active.is_none());
        let before = store.read_account_ciphertext(&first.account.key).unwrap();

        let replaced = save_login_auth(&store, &crypto, Some("work"), &raw).unwrap();
        assert!(replaced.updated);
        assert_eq!(store.load_registry().unwrap().accounts.len(), 1);
        assert_ne!(
            store.read_account_ciphertext(&first.account.key).unwrap(),
            before
        );
    }
}
