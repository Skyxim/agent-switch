use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Context, Result};
use base64::prelude::*;
use chrono::Utc;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::load_global_config;
use crate::crypto::plain::MAGIC_PLAIN;
use crate::crypto::{CryptoManager, CryptoProvider};
use crate::util::{atomic_write, ensure_private_dir};
use crate::vault::{
    classify_snapshot, probe_provider_write, verify_provider_frame, Registry, SnapshotFrame, Store,
};

/// 备份文件魔数 (7 字节)
pub const ARCHIVE_MAGIC: &[u8; 7] = b"AGSEXP1";
/// 备份文件协议版本
pub const ARCHIVE_VERSION: u8 = 0x01;
/// 不兼容旧数据恢复包的独立魔数 (7 字节)
pub const RECOVERY_MAGIC: &[u8; 7] = b"AGSREC1";
/// 恢复包协议版本
pub const RECOVERY_VERSION: u8 = 0x01;
/// 随机 Salt 长度 (16 字节)
pub const SALT_LEN: usize = 16;
/// 随机 Nonce 长度 (12 字节)
pub const NONCE_LEN: usize = 12;
/// PBKDF2 迭代轮数
pub const KDF_ITERATIONS: u32 = 100_000;
/// 二进制文件头总长度 (7 + 1 + 16 + 12 = 36 字节)
pub const HEADER_LEN: usize = 7 + 1 + SALT_LEN + NONCE_LEN;

/// 跨应用多账号加密备份包数据结构
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExportArchive {
    pub format_version: u32, // 1
    pub exported_at: String, // RFC3339
    pub cli_version: String,
    pub apps: HashMap<String, AppArchiveData>,
}

impl ExportArchive {
    pub fn new() -> Self {
        Self {
            format_version: 1,
            exported_at: chrono::Utc::now().to_rfc3339(),
            cli_version: env!("CARGO_PKG_VERSION").to_string(),
            apps: HashMap::new(),
        }
    }
}

impl Default for ExportArchive {
    fn default() -> Self {
        Self::new()
    }
}

/// 单个应用的账号备份数据
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppArchiveData {
    pub registry: crate::vault::Registry,
    /// 账号 key -> Base64 编码的明文凭证字节
    pub accounts: HashMap<String, String>,
}

/// 不兼容旧数据的便携加密恢复包。文件内容只保存原始字节的 Base64，
/// 不依赖当前机器的钥匙串，也不会把旧明文直接写入 backups/。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryBundle {
    pub format_version: u32,
    pub created_at: String,
    pub agent: String,
    /// 相对路径 -> Base64 编码的原始文件字节
    pub files: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct RecoveryImportReport {
    pub agent: String,
    pub restored_files: usize,
    pub cleaned_existing: bool,
    pub backup_path: Option<PathBuf>,
}

impl RecoveryBundle {
    pub fn new(agent: impl Into<String>) -> Self {
        Self {
            format_version: 1,
            created_at: Utc::now().to_rfc3339(),
            agent: agent.into(),
            files: HashMap::new(),
        }
    }

    pub fn insert_file(&mut self, relative_path: impl Into<String>, raw_bytes: &[u8]) {
        self.files
            .insert(relative_path.into(), BASE64_STANDARD.encode(raw_bytes));
    }

    pub fn get_file(&self, relative_path: &str) -> Option<Result<Vec<u8>>> {
        self.files.get(relative_path).map(|encoded| {
            BASE64_STANDARD.decode(encoded).map_err(|error| {
                anyhow::anyhow!("Failed to Base64-decode recovery bundle file: {}", error)
            })
        })
    }

    fn validate(&self) -> Result<()> {
        if self.format_version != 1 {
            bail!(
                "Unsupported recovery bundle format version: {} (currently supported: 1)",
                self.format_version
            );
        }
        if self.agent.is_empty()
            || self.agent == "."
            || self.agent == ".."
            || self.agent.contains(['/', '\\', '\0'])
        {
            bail!("Invalid agent identifier in recovery bundle");
        }
        if self.files.is_empty() {
            bail!("Recovery bundle contains no restorable files");
        }
        for relative_path in self.files.keys() {
            validate_recovery_relative_path(relative_path)?;
            if relative_path != "registry.json"
                && !relative_path.starts_with("accounts/")
                && !relative_path.starts_with("backups/")
                && !relative_path.starts_with("other/")
            {
                bail!(
                    "Recovery bundle contains unsupported top-level path: {}",
                    relative_path
                );
            }
        }
        Ok(())
    }
}

fn validate_recovery_relative_path(path: &str) -> Result<()> {
    if path.is_empty() || path.contains('\0') || path.contains('\\') {
        bail!("Recovery bundle contains an invalid file path");
    }
    if path.starts_with('/') || path.contains(':') {
        bail!("Recovery bundle rejects absolute or drive-prefixed paths");
    }
    let path = Path::new(path);
    if path
        .components()
        .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        bail!("Recovery bundle rejects paths containing .. or non-normal components");
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct ValidatedRecoveryBundle {
    agent: String,
    snapshots: Vec<(String, Vec<u8>)>,
}

/// 所有恢复包结构与本地路径约束都在访问目标密钥库或创建目录前完成。
fn validate_recovery_bundle(
    bundle: &RecoveryBundle,
    base_dir: &Path,
) -> Result<ValidatedRecoveryBundle> {
    bundle.validate()?;
    let (store, agent_dir) = resolve_agent_store(base_dir, &bundle.agent);
    validate_recovery_target_safety(base_dir, &agent_dir, &store)?;

    let registry_bytes = bundle
        .get_file("registry.json")
        .transpose()?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Recovery bundle is missing registry.json; cannot confirm restored account set"
            )
        })?;
    let registry: Registry = serde_json::from_slice(&registry_bytes)
        .context("registry.json in recovery bundle is not a valid registry")?;
    if registry.version != crate::vault::REGISTRY_VERSION {
        bail!("Registry version in recovery bundle is unsupported");
    }
    let mut expected_account_ids = std::collections::BTreeSet::new();
    for account in &registry.accounts {
        if account.key.is_empty() || account.key.contains(['\0', '\r', '\n']) {
            bail!("Registry in recovery bundle contains an invalid account key");
        }
        let file_id = recovery_file_id_for_key(&account.key);
        if !expected_account_ids.insert(file_id) {
            bail!("Registry in recovery bundle has duplicate account snapshot mappings");
        }
    }
    for key in [registry.active.as_deref(), registry.previous.as_deref()]
        .into_iter()
        .flatten()
    {
        if !registry.accounts.iter().any(|account| account.key == key) {
            bail!("Registry active/previous in recovery bundle point to non-existent accounts");
        }
    }

    let mut snapshots = Vec::new();
    let mut seen_ids = std::collections::BTreeSet::new();
    for relative in bundle.files.keys() {
        if relative == "registry.json" {
            continue;
        }
        if relative.starts_with("backups/") || relative.starts_with("other/") {
            continue;
        }
        let file_id = recovery_snapshot_file_id(relative).ok_or_else(|| {
            anyhow::anyhow!(
                "Recovery bundle contains unsupported file path: {}",
                relative
            )
        })?;
        if !seen_ids.insert(file_id.clone()) {
            bail!(
                "Recovery bundle contains duplicate account snapshot: {}",
                relative
            );
        }
        let bytes = bundle
            .get_file(relative)
            .ok_or_else(|| anyhow::anyhow!("Recovery bundle is missing file {}", relative))?
            .with_context(|| {
                format!(
                    "Failed to Base64-decode recovery bundle file ({})",
                    relative
                )
            })?;
        snapshots.push((file_id, bytes));
    }
    if snapshots.is_empty() {
        bail!("Recovery bundle has no account snapshots that can be safely restored");
    }
    if seen_ids != expected_account_ids {
        bail!("Recovery bundle account snapshots do not match registry.json");
    }

    Ok(ValidatedRecoveryBundle {
        agent: bundle.agent.clone(),
        snapshots,
    })
}

fn validate_recovery_target_safety(base_dir: &Path, agent_dir: &Path, store: &Store) -> Result<()> {
    use std::path::Component;

    let relative = agent_dir.strip_prefix(base_dir).with_context(|| {
        format!(
            "Recovery target directory is outside AGS_HOME: {}",
            agent_dir.display()
        )
    })?;
    if relative
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        bail!("Invalid recovery target directory path");
    }

    let mut current = base_dir.to_path_buf();
    if current.exists() && fs::symlink_metadata(&current)?.file_type().is_symlink() {
        bail!(
            "Recovery target root directory cannot be a symlink: {}",
            current.display()
        );
    }
    for component in relative.components() {
        let Component::Normal(part) = component else {
            bail!("Invalid recovery target directory path");
        };
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    bail!(
                        "Recovery target path cannot contain symlinks: {}",
                        current.display()
                    );
                }
                if current == agent_dir {
                    if !metadata.is_dir() {
                        bail!(
                            "Recovery target path is not a directory: {}",
                            current.display()
                        );
                    }
                } else if !metadata.is_dir() && metadata.is_file() {
                    bail!(
                        "Parent of recovery target path is not a directory: {}",
                        current.display()
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }

    for path in [
        store.registry_path(),
        store.accounts_dir(),
        store.snapshot_path("__ags_recovery_validation_path_probe__"),
    ] {
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!("Recovery target cannot be a symlink: {}", path.display())
            }
            Ok(metadata) if path == store.accounts_dir() && !metadata.is_dir() => {
                bail!(
                    "Recovery target accounts path is not a directory: {}",
                    path.display()
                )
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn recovery_file_id_for_key(key: &str) -> String {
    let hash = Sha256::digest(key.as_bytes());
    hex::encode(&hash[..12])
}

impl AppArchiveData {
    pub fn new(registry: crate::vault::Registry) -> Self {
        Self {
            registry,
            accounts: HashMap::new(),
        }
    }

    /// 插入原始明文凭证字节（自动进行 Base64 编码存储）
    pub fn insert_credential(&mut self, key: impl Into<String>, raw_bytes: &[u8]) {
        self.accounts
            .insert(key.into(), BASE64_STANDARD.encode(raw_bytes));
    }

    /// 获取并解码指定账号的明文凭证字节
    pub fn get_credential(&self, key: &str) -> Option<Result<Vec<u8>>> {
        self.accounts.get(key).map(|b64| {
            BASE64_STANDARD
                .decode(b64)
                .map_err(|e| anyhow::anyhow!("Base64 decoding failed: {}", e))
        })
    }
}

/// 标准 PBKDF2-HMAC-SHA256 密钥派生实现（针对 32 字节输出优化）
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    assert!(iterations > 0, "iterations must be positive");

    // 计算 HMAC-SHA256 的密钥补齐
    let mut k_pad = [0u8; 64];
    if password.len() > 64 {
        let mut hasher = Sha256::new();
        hasher.update(password);
        let digest = hasher.finalize();
        k_pad[..32].copy_from_slice(&digest);
    } else {
        k_pad[..password.len()].copy_from_slice(password);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }

    // 预计算 inner 和 outer 的基础 hasher 状态，避免每轮迭代重复计算 64 字节 padding
    let mut inner_base = Sha256::new();
    inner_base.update(ipad);

    let mut outer_base = Sha256::new();
    outer_base.update(opad);

    let hmac = |data: &[u8]| -> [u8; 32] {
        let mut inner = inner_base.clone();
        inner.update(data);
        let inner_hash = inner.finalize();

        let mut outer = outer_base.clone();
        outer.update(inner_hash);
        let result = outer.finalize();

        let mut out = [0u8; 32];
        out.copy_from_slice(&result);
        out
    };

    // U_1 = PRF(P, salt || INT_32_BE(1))
    let mut initial_data = Vec::with_capacity(salt.len() + 4);
    initial_data.extend_from_slice(salt);
    initial_data.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac(&initial_data);
    let mut result = u;

    for _ in 1..iterations {
        u = hmac(&u);
        for j in 0..32 {
            result[j] ^= u[j];
        }
    }

    result
}

/// 基于密码与 16 字节随机 Salt 派生 32 字节 AES-256 密钥
pub fn derive_key(password: &str, salt: &[u8; SALT_LEN]) -> [u8; 32] {
    pbkdf2_hmac_sha256(password.as_bytes(), salt, KDF_ITERATIONS)
}

fn encrypt_container(
    magic: &[u8; 7],
    version: u8,
    plaintext: &[u8],
    password: &str,
) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    OsRng
        .try_fill_bytes(&mut salt)
        .map_err(|e| anyhow::anyhow!("OS secure random source unavailable: {}", e))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut nonce_bytes)
        .map_err(|e| anyhow::anyhow!("OS secure random source unavailable: {}", e))?;

    let key = derive_key(password, &salt);
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| anyhow::anyhow!("Failed to initialize AES-256-GCM encryptor: {}", e))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| anyhow::anyhow!("AES-256-GCM encryption failed: {}", e))?;

    let mut output = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    output.extend_from_slice(magic);
    output.push(version);
    output.extend_from_slice(&salt);
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);

    Ok(output)
}

fn decrypt_container(
    magic: &[u8; 7],
    version: u8,
    data: &[u8],
    password: &str,
    label: &str,
) -> Result<Vec<u8>> {
    if data.len() < HEADER_LEN {
        bail!("Invalid {}: data too short", label);
    }

    if &data[..7] != magic {
        bail!("Invalid {}: header magic mismatch", label);
    }

    let actual_version = data[7];
    if actual_version != version {
        let short_label = label.strip_suffix(" file").unwrap_or(label);
        bail!(
            "Unsupported {} version: 0x{:02x} (currently supported: 0x{:02x})",
            short_label,
            actual_version,
            version
        );
    }

    // AES-GCM tag 长度为 16 字节，总密文长度至少应包含 tag
    if data.len() < HEADER_LEN + 16 {
        bail!("Incorrect password or {} is corrupted", label);
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&data[8..24]);

    let nonce_bytes = &data[24..36];
    let ciphertext = &data[36..];

    let key = derive_key(password, &salt);
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| anyhow::anyhow!("Failed to initialize AES-256-GCM decryptor: {}", e))?;
    let nonce = Nonce::from_slice(nonce_bytes);

    let decrypted = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| anyhow::anyhow!("Incorrect password or {} is corrupted", label))?;

    Ok(decrypted)
}

/// 将 `ExportArchive` 数据打包并使用密码进行 AES-256-GCM 加密，封装为 `AGSEXP1` 格式二进制
pub fn encrypt_archive(archive: &ExportArchive, password: &str) -> Result<Vec<u8>> {
    let json_bytes = serde_json::to_vec(archive)
        .map_err(|e| anyhow::anyhow!("Failed to serialize archive data to JSON: {}", e))?;
    encrypt_container(ARCHIVE_MAGIC, ARCHIVE_VERSION, &json_bytes, password)
}

/// 校验 `AGSEXP1` 格式二进制文件，使用密码解密并解析出 `ExportArchive`
pub fn decrypt_archive(data: &[u8], password: &str) -> Result<ExportArchive> {
    let decrypted = decrypt_container(
        ARCHIVE_MAGIC,
        ARCHIVE_VERSION,
        data,
        password,
        "backup file",
    )?;

    let archive: ExportArchive = serde_json::from_slice(&decrypted)
        .map_err(|e| anyhow::anyhow!("Failed to parse backup data: {}", e))?;

    Ok(archive)
}

/// 将不兼容旧数据恢复包使用独立密码加密为 `AGSREC1` 格式。
pub fn encrypt_recovery_bundle(bundle: &RecoveryBundle, password: &str) -> Result<Vec<u8>> {
    let json_bytes = serde_json::to_vec(bundle)
        .map_err(|e| anyhow::anyhow!("Failed to serialize recovery bundle to JSON: {}", e))?;
    encrypt_container(RECOVERY_MAGIC, RECOVERY_VERSION, &json_bytes, password)
}

/// 使用密码解密 `AGSREC1` 恢复包。
pub fn decrypt_recovery_bundle(data: &[u8], password: &str) -> Result<RecoveryBundle> {
    let decrypted = decrypt_container(
        RECOVERY_MAGIC,
        RECOVERY_VERSION,
        data,
        password,
        "recovery bundle",
    )?;
    let bundle: RecoveryBundle = serde_json::from_slice(&decrypted)
        .map_err(|e| anyhow::anyhow!("Failed to parse recovery bundle data: {}", e))?;
    Ok(bundle)
}

#[derive(Clone)]
pub struct ExportOptions {
    pub base_dir: PathBuf,
    pub output_path: PathBuf,
    pub password: String,
    pub target_agents: Vec<String>,
}

impl ExportOptions {
    pub fn new(
        base_dir: PathBuf,
        output_path: PathBuf,
        password: impl Into<String>,
        target_agents: Vec<String>,
    ) -> Self {
        Self {
            base_dir,
            output_path,
            password: password.into(),
            target_agents,
        }
    }

    pub fn key(&self) -> &str {
        &self.password
    }
}

impl std::fmt::Debug for ExportOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportOptions")
            .field("base_dir", &self.base_dir)
            .field("output_path", &self.output_path)
            .field("password", &"<REDACTED>")
            .field("target_agents", &self.target_agents)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct ExportReport {
    pub output_path: PathBuf,
    pub exported_agents: Vec<String>,
    pub agent_counts: std::collections::HashMap<String, usize>,
    pub total_accounts: usize,
    pub file_size: u64,
}

#[derive(Clone)]
pub struct ImportOptions {
    pub base_dir: PathBuf,
    pub input_path: PathBuf,
    pub password: String,
    pub target_agents: Option<Vec<String>>,
    pub clean_incompatible: bool,
    pub overwrite: bool,
}

impl ImportOptions {
    pub fn new(base_dir: PathBuf, input_path: PathBuf, password: impl Into<String>) -> Self {
        Self {
            base_dir,
            input_path,
            password: password.into(),
            target_agents: None,
            clean_incompatible: false,
            overwrite: true,
        }
    }

    pub fn key(&self) -> &str {
        &self.password
    }
}

impl std::fmt::Debug for ImportOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportOptions")
            .field("base_dir", &self.base_dir)
            .field("input_path", &self.input_path)
            .field("password", &"<REDACTED>")
            .field("target_agents", &self.target_agents)
            .field("clean_incompatible", &self.clean_incompatible)
            .field("overwrite", &self.overwrite)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct ImportReport {
    pub imported_agents: Vec<String>,
    pub agent_details: std::collections::HashMap<String, (usize, usize)>,
    pub total_accounts: usize,
    pub total_new: usize,
    pub total_merged: usize,
    pub backup_dirs: Vec<PathBuf>,
    pub backup_paths: Vec<PathBuf>,
    pub cleaned_agents: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CompatibilityStatus {
    Clean,
    Compatible,
    Incompatible(String),
}

/// 检查指定 Agent 本地已有数据的兼容性状态
pub fn check_agent_compatibility(
    agent_dir: &Path,
    crypto: &dyn crate::crypto::CryptoProvider,
) -> CompatibilityStatus {
    if !agent_dir.exists() {
        return CompatibilityStatus::Clean;
    }

    let store = Store::new(agent_dir.to_path_buf());
    if !store.registry_path().exists() {
        let accounts_dir = store.accounts_dir();
        if accounts_dir.exists() {
            if let Ok(entries) = fs::read_dir(&accounts_dir) {
                if entries.flatten().next().is_some() {
                    return CompatibilityStatus::Incompatible(
                        "Credential snapshot files exist but valid registry.json is missing"
                            .to_string(),
                    );
                }
            }
        }
        return CompatibilityStatus::Clean;
    }

    let reg = match store.load_registry() {
        Ok(r) => r,
        Err(e) => {
            return CompatibilityStatus::Incompatible(format!("Registry is corrupted: {}", e))
        }
    };

    let mut expected_snapshots = std::collections::BTreeSet::new();
    for acc in &reg.accounts {
        let snap_path = store.snapshot_path(&acc.key);
        expected_snapshots.insert(snap_path.clone());
        if snap_path.exists() {
            match fs::read(&snap_path) {
                Ok(bytes) => {
                    if matches!(classify_snapshot(&bytes), SnapshotFrame::Unframed) {
                        return CompatibilityStatus::Incompatible(format!(
                            "Account '{}' is still in legacy unframed format; run `ags crypto migrate --preview` first, or use --clean to clean it",
                            acc.key
                        ));
                    }
                }
                Err(e) => {
                    return CompatibilityStatus::Incompatible(format!(
                        "Failed to read credential snapshot for account '{}': {}",
                        acc.key, e
                    ));
                }
            }
            if let Err(e) = store.read_account(&acc.key, crypto) {
                return CompatibilityStatus::Incompatible(format!(
                    "Credentials for account '{}' cannot be decrypted with the current local key or engine: {}",
                    acc.key, e
                ));
            }
        } else {
            return CompatibilityStatus::Incompatible(format!(
                "Account '{}' is registered but its credential snapshot file is missing",
                acc.key
            ));
        }
    }

    let accounts_dir = store.accounts_dir();
    if accounts_dir.exists() {
        match fs::read_dir(&accounts_dir) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let is_file = entry
                        .file_type()
                        .map(|file_type| file_type.is_file())
                        .unwrap_or(false);
                    if is_file && !expected_snapshots.contains(&entry.path()) {
                        return CompatibilityStatus::Incompatible(
                            "Unregistered orphan snapshot files exist in the credentials directory; their origin and key cannot be confirmed".to_string(),
                        );
                    }
                }
            }
            Err(e) => {
                return CompatibilityStatus::Incompatible(format!(
                    "Failed to read credentials directory: {}",
                    e
                ));
            }
        }
    }

    let mut backup_files = Vec::new();
    if let Err(e) = collect_files_recursive(&store.backups_dir(), &mut backup_files) {
        return CompatibilityStatus::Incompatible(format!(
            "Failed to inspect backups directory: {}",
            e
        ));
    }
    for path in backup_files {
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) => {
                return CompatibilityStatus::Incompatible(format!(
                    "Failed to read backup file {}: {}",
                    path.display(),
                    e
                ));
            }
        };
        if bytes.starts_with(ARCHIVE_MAGIC) || bytes.starts_with(RECOVERY_MAGIC) {
            continue;
        }
        if matches!(classify_snapshot(&bytes), SnapshotFrame::Unframed) {
            return CompatibilityStatus::Incompatible(format!(
                "Backups directory contains legacy unframed file {}; run `ags crypto migrate --preview` first, or use --clean to include it in an encrypted recovery bundle and clean it",
                path.display()
            ));
        }
    }

    if reg.accounts.is_empty() && !store.backups_dir().exists() {
        CompatibilityStatus::Clean
    } else if reg.accounts.is_empty() {
        // 只有旧备份被纳入检查且没有账号时，仍按兼容处理（clean 后迁移）。
        CompatibilityStatus::Compatible
    } else {
        CompatibilityStatus::Compatible
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackupKind {
    PortableArchive,
    RawRecovery,
}

#[derive(Debug, Clone)]
struct PreparedBackup {
    dir: PathBuf,
    file: PathBuf,
    bytes: Vec<u8>,
    kind: BackupKind,
}

#[derive(Debug, Clone)]
struct PreparedAgentImport {
    agent: String,
    agent_dir: PathBuf,
    store: Store,
    clean_required: bool,
    backup: Option<PreparedBackup>,
    credentials: Vec<(String, Vec<u8>)>,
    updated_registry: Registry,
    app_new: usize,
    app_merged: usize,
}

#[derive(Debug)]
struct AgentRollback {
    store: Store,
    registry: Option<Vec<u8>>,
    accounts: BTreeMap<PathBuf, Vec<u8>>,
    backups: BTreeMap<PathBuf, Vec<u8>>,
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let mut entries = fs::read_dir(dir)
        .with_context(|| format!("Failed to read directory: {}", dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.path());
    for entry in entries {
        let file_type = entry.file_type()?;
        let path = entry.path();
        if file_type.is_dir() {
            collect_files_recursive(&path, out)?;
        } else if file_type.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

fn capture_tree(dir: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
    let mut files = Vec::new();
    collect_files_recursive(dir, &mut files)?;
    let mut captured = BTreeMap::new();
    for path in files {
        let bytes = fs::read(&path)
            .with_context(|| format!("Failed to read pre-import file: {}", path.display()))?;
        captured.insert(path, bytes);
    }
    Ok(captured)
}

fn restore_tree(dir: &Path, saved: &BTreeMap<PathBuf, Vec<u8>>, label: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if dir.exists() {
        match fs::read_dir(dir) {
            Ok(entries) => {
                for entry in entries {
                    let entry = match entry {
                        Ok(value) => value,
                        Err(error) => {
                            errors.push(format!(
                                "Failed to read {} directory to roll back: {}",
                                label, error
                            ));
                            continue;
                        }
                    };
                    if entry
                        .file_type()
                        .map(|file_type| file_type.is_file())
                        .unwrap_or(false)
                        && !saved.contains_key(&entry.path())
                    {
                        if let Err(error) = fs::remove_file(entry.path()) {
                            errors.push(format!(
                                "Failed to remove newly added {} ({}): {}",
                                label,
                                entry.path().display(),
                                error
                            ));
                        }
                    }
                }
            }
            Err(error) => errors.push(format!(
                "Failed to read {} directory to roll back: {}",
                label, error
            )),
        }
    }
    for (path, bytes) in saved {
        if let Err(error) = atomic_write(path, bytes) {
            errors.push(format!(
                "Failed to restore {} ({}): {}",
                label,
                path.display(),
                error
            ));
        }
    }
    errors
}

impl AgentRollback {
    fn capture(store: &Store) -> Result<Self> {
        let registry = if store.registry_path().exists() {
            Some(fs::read(store.registry_path()).with_context(|| {
                format!(
                    "Failed to read pre-import registry: {}",
                    store.registry_path().display()
                )
            })?)
        } else {
            None
        };

        let accounts = capture_tree(&store.accounts_dir())?;
        let backups = capture_tree(&store.backups_dir())?;

        Ok(Self {
            store: store.clone(),
            registry,
            accounts,
            backups,
        })
    }

    fn restore(&self) -> Result<()> {
        let mut errors = Vec::new();
        let registry_path = self.store.registry_path();
        let registry_result = match &self.registry {
            Some(bytes) => atomic_write(&registry_path, bytes),
            None if registry_path.exists() => fs::remove_file(&registry_path).map_err(Into::into),
            None => Ok(()),
        };
        if let Err(error) = registry_result {
            errors.push(format!("Failed to restore registry: {}", error));
        }

        errors.extend(restore_tree(
            &self.store.accounts_dir(),
            &self.accounts,
            "snapshot",
        ));
        errors.extend(restore_tree(
            &self.store.backups_dir(),
            &self.backups,
            "backup",
        ));
        if errors.is_empty() {
            Ok(())
        } else {
            bail!(errors.join("; "))
        }
    }
}

fn resolve_agent_store(base_dir: &Path, agent: &str) -> (Store, PathBuf) {
    if let Some(agent_app) = crate::agent::get_agent(agent) {
        let store = agent_app.default_store(base_dir);
        let dir = store.dir().to_path_buf();
        (store, dir)
    } else {
        let dir = base_dir.join(agent);
        (Store::new(dir.clone()), dir)
    }
}

fn unique_backup_dir(agent_dir: &Path, prefix: &str) -> PathBuf {
    // 仅规划路径；真正的私有目录必须留到全部预检成功后创建，避免失败导入
    // 在本地留下空目录等副作用。
    let backups_root = agent_dir.join("backups");
    let mut candidate = backups_root.join(prefix);
    let mut suffix = 1usize;
    while candidate.exists() {
        candidate = backups_root.join(format!("{}_{}", prefix, suffix));
        suffix += 1;
    }
    candidate
}

fn create_private_dir(path: &Path) -> Result<()> {
    ensure_private_dir(path).with_context(|| {
        format!(
            "Failed to create private backup directory: {}",
            path.display()
        )
    })
}

fn ensure_import_target_usable(crypto: &dyn CryptoProvider) -> Result<()> {
    probe_provider_write(crypto, b"agent-switch import probe")
        .context("Cannot write credentials with the current target storage engine: check system credential store, AGS_KEY, or plain configuration")
}

fn build_raw_recovery_bundle(agent_dir: &Path, agent: &str) -> Result<RecoveryBundle> {
    let store = Store::new(agent_dir.to_path_buf());
    let mut bundle = RecoveryBundle::new(agent);
    if store.registry_path().exists() {
        let bytes = fs::read(store.registry_path()).with_context(|| {
            format!(
                "Failed to read registry to restore: {}",
                store.registry_path().display()
            )
        })?;
        bundle.insert_file("registry.json", &bytes);
    }

    let mut captured = Vec::new();
    collect_files_recursive(&store.accounts_dir(), &mut captured)?;
    collect_files_recursive(&store.backups_dir(), &mut captured)?;
    captured.sort();
    for path in captured {
        let relative = path
            .strip_prefix(agent_dir)
            .map(|path| path.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| {
                format!(
                    "other/{}",
                    path.file_name().unwrap_or_default().to_string_lossy()
                )
            });
        let bytes = fs::read(&path).with_context(|| {
            format!(
                "Failed to read credential file to restore: {}",
                path.display()
            )
        })?;
        bundle.insert_file(relative, &bytes);
    }
    Ok(bundle)
}

fn build_portable_backup(
    store: &Store,
    agent: &str,
    registry: &Registry,
    local_crypto: &dyn CryptoProvider,
) -> Result<ExportArchive> {
    let mut backup_archive = ExportArchive::new();
    let mut app_data = AppArchiveData::new(registry.clone());
    for account in &registry.accounts {
        let raw = store
            .read_account(&account.key, local_crypto)
            .with_context(|| {
                format!(
                    "Failed to decrypt local account '{}' before import; refusing to create an incomplete recovery bundle",
                    account.key
                )
            })?;
        app_data.insert_credential(&account.key, &raw);
    }
    backup_archive.apps.insert(agent.to_string(), app_data);
    Ok(backup_archive)
}

fn remove_agent_state(store: &Store, keep_backup_dir: Option<&Path>) -> Result<()> {
    let registry_path = store.registry_path();
    if registry_path.exists() {
        fs::remove_file(&registry_path).with_context(|| {
            format!(
                "Failed to clean up incompatible registry: {}",
                registry_path.display()
            )
        })?;
    }

    for (dir, label) in [
        (store.accounts_dir(), "incompatible credentials"),
        (store.backups_dir(), "legacy backups"),
    ] {
        if !dir.exists() {
            continue;
        }
        for entry in fs::read_dir(&dir)
            .with_context(|| format!("Failed to read {} directory: {}", label, dir.display()))?
        {
            let entry = entry?;
            let path = entry.path();
            if keep_backup_dir.is_some_and(|keep| path == keep) {
                continue;
            }
            if entry.file_type()?.is_dir() {
                // 保持保留目录链不变，其余备份子目录一并清理。
                fs::remove_dir_all(&path)
                    .with_context(|| format!("Failed to clean up {}: {}", label, path.display()))?;
            } else {
                fs::remove_file(&path)
                    .with_context(|| format!("Failed to clean up {}: {}", label, path.display()))?;
            }
        }
    }
    Ok(())
}

fn prepare_agent_import(
    opts: &ImportOptions,
    agent: &str,
    app_data: &AppArchiveData,
    local_crypto: &dyn CryptoProvider,
) -> Result<PreparedAgentImport> {
    let (store, agent_dir) = resolve_agent_store(&opts.base_dir, agent);
    let compat = check_agent_compatibility(&agent_dir, local_crypto);

    let clean_required = match &compat {
        CompatibilityStatus::Incompatible(reason) => {
            if !opts.clean_incompatible {
                bail!(
                    "Incompatible local data detected for app [{}] (reason: {}). Confirm cleaning and resetting before import (or use --clean)",
                    agent,
                    reason
                );
            }
            true
        }
        CompatibilityStatus::Compatible | CompatibilityStatus::Clean => false,
    };

    let base_registry = if clean_required {
        Registry::default()
    } else {
        store
            .load_registry()
            .with_context(|| format!("Failed to read local registry for app [{}]", agent))?
    };

    let mut decoded = Vec::with_capacity(app_data.registry.accounts.len());
    for account in &app_data.registry.accounts {
        let raw = match app_data.get_credential(&account.key) {
            Some(result) => result.with_context(|| {
                format!(
                    "Invalid credential encoding for account '{}' in archive (agent: '{}')",
                    account.key, agent
                )
            })?,
            None => bail!(
                "Account '{}' in archive is missing credential data (agent: '{}')",
                account.key,
                agent
            ),
        };
        decoded.push((account.clone(), raw));
    }

    let mut updated_registry = base_registry.clone();
    let mut credentials = Vec::new();
    let mut app_new = 0usize;
    let mut app_merged = 0usize;

    for (account, raw) in decoded {
        let is_existing = updated_registry
            .find_by_key_or_email(&account.key, &account.email)
            .is_some();
        if is_existing && !opts.overwrite {
            continue;
        }
        let key = account.key.clone();
        let (is_update, _) = updated_registry.add_or_update(account);
        if is_update {
            app_merged += 1;
        } else {
            app_new += 1;
        }
        credentials.push((key, raw));
    }

    if updated_registry.active.is_none() {
        updated_registry.active = app_data.registry.active.clone();
    }

    let backup = match &compat {
        CompatibilityStatus::Clean => None,
        CompatibilityStatus::Compatible => {
            let backup_archive =
                build_portable_backup(&store, agent, &base_registry, local_crypto)?;
            let bytes = encrypt_archive(&backup_archive, &opts.password)?;
            let ts = Utc::now().format("%Y%m%d_%H%M%S_%f");
            let dir = unique_backup_dir(&agent_dir, &format!("pre_import_{}", ts));
            let file = dir.join("recovery.agx");
            Some(PreparedBackup {
                dir,
                file,
                bytes,
                kind: BackupKind::PortableArchive,
            })
        }
        CompatibilityStatus::Incompatible(_) => {
            let bundle = build_raw_recovery_bundle(&agent_dir, agent)?;
            let bytes = encrypt_recovery_bundle(&bundle, &opts.password)?;
            let ts = Utc::now().format("%Y%m%d_%H%M%S_%f");
            let dir = unique_backup_dir(&agent_dir, &format!("incompatible_{}", ts));
            let file = dir.join("recovery.agsrec");
            Some(PreparedBackup {
                dir,
                file,
                bytes,
                kind: BackupKind::RawRecovery,
            })
        }
    };

    Ok(PreparedAgentImport {
        agent: agent.to_string(),
        agent_dir,
        store,
        clean_required,
        backup,
        credentials,
        updated_registry,
        app_new,
        app_merged,
    })
}

fn verify_backup_file(backup: &PreparedBackup, password: &str) -> Result<()> {
    let written = fs::read(&backup.file).with_context(|| {
        format!(
            "Failed to re-read recovery bundle: {}",
            backup.file.display()
        )
    })?;
    match backup.kind {
        BackupKind::PortableArchive => {
            decrypt_archive(&written, password).with_context(|| {
                format!(
                    "Failed to verify pre-import recovery bundle: {}",
                    backup.file.display()
                )
            })?;
        }
        BackupKind::RawRecovery => {
            decrypt_recovery_bundle(&written, password).with_context(|| {
                format!(
                    "Failed to verify incompatible-data recovery bundle: {}",
                    backup.file.display()
                )
            })?;
        }
    }
    Ok(())
}

fn rollback_import(
    rollbacks: &[AgentRollback],
    created_backups: &[PathBuf],
    error: anyhow::Error,
) -> Result<ImportReport> {
    let mut rollback_errors = Vec::new();
    for rollback in rollbacks.iter().rev() {
        if let Err(restore_error) = rollback.restore() {
            rollback_errors.push(format!(
                "Failed to restore {}: {}",
                rollback.store.dir().display(),
                restore_error
            ));
        }
    }

    if !rollback_errors.is_empty() {
        let retained = created_backups
            .iter()
            .filter(|path| path.exists())
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>();
        let retained_note = if retained.is_empty() {
            "Could not find the recovery bundle generated by this run; inspect the backups/ directory".to_string()
        } else {
            format!("Recovery bundles retained: {}", retained.join(", "))
        };
        return Err(error.context(format!(
            "Import failed and rollback was incomplete: {}; {}",
            rollback_errors.join("；"),
            retained_note
        )));
    }

    let mut cleanup_errors = Vec::new();
    for backup_dir in created_backups.iter().rev() {
        if backup_dir.exists() {
            if let Err(cleanup_error) = fs::remove_dir_all(backup_dir) {
                cleanup_errors.push(format!(
                    "Failed to clean up backup {}: {}",
                    backup_dir.display(),
                    cleanup_error
                ));
            }
        }
    }

    if cleanup_errors.is_empty() {
        Err(error.context("Import failed; local changes from this import were rolled back"))
    } else {
        Err(error.context(format!(
            "Import failed; local changes were rolled back, but cleaning up backups was incomplete: {}",
            cleanup_errors.join("；")
        )))
    }
}

fn rollback_recovery_import(
    rollback: &AgentRollback,
    backup_dir: Option<&Path>,
    error: anyhow::Error,
) -> Result<RecoveryImportReport> {
    match rollback.restore() {
        Ok(()) => {
            if let Some(dir) = backup_dir {
                let _ = fs::remove_dir_all(dir);
            }
            Err(error.context("Recovery failed; local changes from this run were rolled back"))
        }
        Err(restore_error) => {
            let retained = backup_dir
                .filter(|path| path.exists())
                .map(|path| format!("; backup retained: {}", path.display()))
                .unwrap_or_else(|| {
                    "; could not find the recovery backup generated by this run".to_string()
                });
            Err(error.context(format!(
                "Recovery failed and automatic rollback was incomplete: {}{}",
                restore_error, retained
            )))
        }
    }
}

fn restore_recovery_bundle_with_crypto(
    base_dir: &Path,
    input_path: &Path,
    password: &str,
    local_crypto: &dyn CryptoProvider,
) -> Result<RecoveryImportReport> {
    if password.trim().is_empty() {
        bail!("Recovery requires a separate decryption passphrase that cannot be empty");
    }
    if !input_path.exists() {
        bail!("Recovery bundle does not exist: {}", input_path.display());
    }
    let encrypted = fs::read(input_path)
        .with_context(|| format!("Failed to read recovery bundle: {}", input_path.display()))?;
    let bundle = decrypt_recovery_bundle(&encrypted, password)?;
    let validated = validate_recovery_bundle(&bundle, base_dir)?;

    // 恢复包可能来自不可信设备；在创建备份或改动任何目标目录前确认当前
    // 目标引擎可写，且输出帧与显式选择的存储引擎一致。
    ensure_import_target_usable(local_crypto)?;

    let agent = validated.agent.clone();
    let (store, agent_dir) = resolve_agent_store(base_dir, &agent);
    let agent_dir_existed = agent_dir.exists();

    let registry_bytes = bundle
        .get_file("registry.json")
        .transpose()?
        .ok_or_else(|| anyhow::anyhow!("Recovery bundle is missing registry.json"))?;
    let mut snapshot_files = Vec::new();
    for (file_id, bytes) in &validated.snapshots {
        let relative = format!("accounts/{}.json", file_id);
        let plaintext = decode_recovery_snapshot(bytes, local_crypto).with_context(|| {
            format!(
                "Failed to decrypt snapshot in recovery bundle ({})",
                relative
            )
        })?;
        let encrypted = local_crypto.encrypt(&plaintext).with_context(|| {
            format!(
                "Failed to re-encrypt recovery snapshot with the current target engine ({})",
                relative
            )
        })?;
        verify_provider_frame(&encrypted, local_crypto)?;
        if local_crypto.decrypt(&encrypted)? != plaintext {
            bail!("Recovery snapshot encryption self-check failed: decrypted data does not match");
        }
        let path = store.accounts_dir().join(format!("{}.json", file_id));
        snapshot_files.push((path, plaintext));
    }
    if !agent_dir.exists() {
        fs::create_dir_all(&agent_dir).with_context(|| {
            format!(
                "Failed to create recovery target directory: {}",
                agent_dir.display()
            )
        })?;
    }

    let before = AgentRollback::capture(&store)?;
    let backup_dir = (!before.accounts.is_empty() || before.registry.is_some()).then(|| {
        unique_backup_dir(
            &agent_dir,
            &format!("pre_recovery_{}", Utc::now().format("%Y%m%d_%H%M%S_%f")),
        )
    });
    let mut backup_path = None;
    if let Some(dir) = &backup_dir {
        if let Err(error) = create_private_dir(dir) {
            let result = rollback_recovery_import(&before, None, error);
            if !agent_dir_existed {
                let _ = fs::remove_dir_all(&agent_dir);
            }
            return result;
        }
        let raw = match build_raw_recovery_bundle(&agent_dir, &agent) {
            Ok(raw) => raw,
            Err(error) => {
                let result = rollback_recovery_import(&before, None, error);
                if !agent_dir_existed {
                    let _ = fs::remove_dir_all(&agent_dir);
                }
                return result;
            }
        };
        let encrypted_backup = match encrypt_recovery_bundle(&raw, password) {
            Ok(bytes) => bytes,
            Err(error) => {
                let result = rollback_recovery_import(&before, Some(dir), error);
                if !agent_dir_existed {
                    let _ = fs::remove_dir_all(&agent_dir);
                }
                return result;
            }
        };
        let file = dir.join("recovery.agsrec");
        if let Err(error) = atomic_write(&file, &encrypted_backup) {
            let result = rollback_recovery_import(&before, Some(dir), error);
            if !agent_dir_existed {
                let _ = fs::remove_dir_all(&agent_dir);
            }
            return result;
        }
        let check = match fs::read(&file) {
            Ok(bytes) => bytes,
            Err(error) => {
                let result = rollback_recovery_import(&before, Some(dir), error.into());
                if !agent_dir_existed {
                    let _ = fs::remove_dir_all(&agent_dir);
                }
                return result;
            }
        };
        if let Err(error) = decrypt_recovery_bundle(&check, password) {
            let result = rollback_recovery_import(&before, Some(dir), error);
            if !agent_dir_existed {
                let _ = fs::remove_dir_all(&agent_dir);
            }
            return result;
        }
        backup_path = Some(file);
    }

    let apply = (|| -> Result<()> {
        for (path, bytes) in &snapshot_files {
            let encrypted = local_crypto.encrypt(bytes)?;
            verify_provider_frame(&encrypted, local_crypto)?;
            atomic_write(path, &encrypted)?;
        }
        atomic_write(&store.registry_path(), &registry_bytes)?;
        Ok(())
    })();

    if let Err(error) = apply {
        let result = rollback_recovery_import(&before, backup_dir.as_deref(), error);
        if !agent_dir_existed {
            let _ = fs::remove_dir_all(&agent_dir);
        }
        return result;
    }

    // 重新从磁盘验证每份新写入快照均能被目标引擎解密且内容一致。
    let verify = (|| -> Result<()> {
        for (path, expected) in &snapshot_files {
            let actual = fs::read(path).with_context(|| {
                format!("Failed to re-read recovery snapshot: {}", path.display())
            })?;
            verify_provider_frame(&actual, local_crypto)?;
            let plaintext = local_crypto.decrypt(&actual).with_context(|| {
                format!(
                    "Failed to decrypt snapshot after recovery: {}",
                    path.display()
                )
            })?;
            if plaintext != *expected {
                bail!("Post-recovery verification failed: snapshot content does not match");
            }
        }
        Ok(())
    })();
    if let Err(error) = verify {
        let result = rollback_recovery_import(&before, backup_dir.as_deref(), error);
        if !agent_dir_existed {
            let _ = fs::remove_dir_all(&agent_dir);
        }
        return result;
    }

    Ok(RecoveryImportReport {
        agent,
        restored_files: snapshot_files.len(),
        cleaned_existing: false,
        backup_path,
    })
}

/// 只读取文件头，拒绝把未知格式交给普通导入或恢复流程。
pub fn inspect_import_input(input_path: &Path) -> Result<ImportInputKind> {
    use std::io::Read;

    let mut file = fs::File::open(input_path)
        .with_context(|| format!("Failed to read backup file: {}", input_path.display()))?;
    let mut magic = [0u8; 7];
    file.read_exact(&mut magic).with_context(|| {
        format!(
            "Failed to identify backup file format: {}",
            input_path.display()
        )
    })?;
    if &magic == ARCHIVE_MAGIC {
        Ok(ImportInputKind::PortableArchive)
    } else if &magic == RECOVERY_MAGIC {
        Ok(ImportInputKind::RawRecovery)
    } else {
        bail!(
            "Unrecognized backup file format (expected AGSEXP1 or AGSREC1 header): {}",
            input_path.display()
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportInputKind {
    PortableArchive,
    RawRecovery,
}

fn recovery_snapshot_file_id(relative_path: &str) -> Option<String> {
    let stripped = relative_path.strip_prefix("accounts/")?;
    let file_name = stripped.strip_suffix(".json")?;
    if file_name.is_empty()
        || file_name.len() != 24
        || !file_name.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    Some(file_name.to_ascii_lowercase())
}

fn decode_recovery_snapshot(raw: &[u8], local_crypto: &dyn CryptoProvider) -> Result<Vec<u8>> {
    let plaintext = match classify_snapshot(raw) {
        SnapshotFrame::Plaintext => raw[MAGIC_PLAIN.len()..].to_vec(),
        SnapshotFrame::Unframed => raw.to_vec(),
        SnapshotFrame::AesV1 => local_crypto
            .decrypt(raw)
            .with_context(|| {
                "AGSV1 snapshot in recovery bundle cannot be decrypted with the current key (requires the original machine AGS_KEY/system credential store, or run `ags export` on the original machine first)"
            })?,
    };
    // 旧快照应始终是 JSON 对象；拒绝把任意二进制内容当凭据重新加密。
    let value: serde_json::Value = serde_json::from_slice(&plaintext)
        .context("Account snapshot in recovery bundle is not valid JSON")?;
    if !value.is_object() {
        bail!("Account snapshot in recovery bundle is not a JSON object");
    }
    Ok(plaintext)
}

/// 导出存储无关且高强度口令加密的便携迁移归档包
pub fn run_export(opts: &ExportOptions) -> Result<ExportReport> {
    let global_config = load_global_config(&opts.base_dir)?;
    let crypto = CryptoManager::create_provider(global_config.crypto_provider.as_deref(), None);
    run_export_with_crypto(opts, &*crypto)
}

pub(crate) fn run_export_with_crypto(
    opts: &ExportOptions,
    crypto: &dyn CryptoProvider,
) -> Result<ExportReport> {
    if opts.password.trim().is_empty() {
        bail!("Export requires a separate encryption passphrase that cannot be empty");
    }

    let mut archive = ExportArchive::new();
    let mut total_accounts = 0;
    let mut exported_agents = Vec::new();
    let mut agent_counts = std::collections::HashMap::new();

    for agent in &opts.target_agents {
        let (store, agent_dir) = resolve_agent_store(&opts.base_dir, agent);

        if !agent_dir.exists() {
            continue;
        }

        let reg = store.load_registry().with_context(|| {
            format!("Failed to read local registry for app '{}'; refusing to generate an incomplete export", agent)
        })?;

        if reg.accounts.is_empty() {
            continue;
        }

        let mut app_data = AppArchiveData::new(reg.clone());
        let mut count = 0;
        for acc in &reg.accounts {
            let raw_bytes = store.read_account(&acc.key, crypto).with_context(|| {
                format!(
                    "Failed to read and decrypt account '{}' (agent: '{}')",
                    acc.key, agent
                )
            })?;
            app_data.insert_credential(&acc.key, &raw_bytes);
            count += 1;
        }

        if !app_data.accounts.is_empty() {
            total_accounts += app_data.accounts.len();
            exported_agents.push(agent.clone());
            agent_counts.insert(agent.clone(), count);
            archive.apps.insert(agent.clone(), app_data);
        }
    }

    if total_accounts == 0 {
        bail!("No managed accounts found to export");
    }

    let encrypted_bytes = encrypt_archive(&archive, &opts.password)?;
    if let Some(parent) = opts.output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    atomic_write(&opts.output_path, &encrypted_bytes)?;

    let file_size = fs::metadata(&opts.output_path)
        .with_context(|| {
            format!(
                "Failed to read export file metadata: {}",
                opts.output_path.display()
            )
        })?
        .len();

    Ok(ExportReport {
        output_path: opts.output_path.clone(),
        exported_agents,
        agent_counts,
        total_accounts,
        file_size,
    })
}

/// 导入便携归档包，自动按当前目标机器的存储引擎重加密，并安全处理不兼容数据
pub fn run_import(opts: &ImportOptions) -> Result<ImportReport> {
    let global_config = load_global_config(&opts.base_dir)?;
    let local_crypto =
        CryptoManager::create_provider(global_config.crypto_provider.as_deref(), None);
    run_import_with_crypto(opts, &*local_crypto)
}

/// 导入独立的 `AGSREC1` 不兼容数据恢复包，并将其中旧快照转换为当前安全引擎。
///
/// `AGSREC1` 文件使用独立密码加密，不依赖原机器的 Keychain/AGS_KEY，因此可跨设备
/// 恢复。恢复前先验证当前目标引擎可写，并保存一份本次操作的加密恢复备份。
pub fn restore_recovery_bundle(opts: &ImportOptions) -> Result<RecoveryImportReport> {
    let global_config = load_global_config(&opts.base_dir)?;
    let local_crypto =
        CryptoManager::create_provider(global_config.crypto_provider.as_deref(), None);
    restore_recovery_bundle_with_crypto(
        &opts.base_dir,
        &opts.input_path,
        &opts.password,
        &*local_crypto,
    )
}

/// 仅解密恢复包并返回其中的 agent；用于 `--agent` 预检，不写任何目标文件。
pub fn recovery_bundle_agent(input_path: &Path, password: &str) -> Result<String> {
    if password.trim().is_empty() {
        bail!("Recovery requires a separate decryption passphrase that cannot be empty");
    }
    let encrypted = fs::read(input_path)
        .with_context(|| format!("Failed to read recovery bundle: {}", input_path.display()))?;
    Ok(decrypt_recovery_bundle(&encrypted, password)?.agent)
}

pub(crate) fn run_import_with_crypto(
    opts: &ImportOptions,
    local_crypto: &dyn CryptoProvider,
) -> Result<ImportReport> {
    if opts.password.trim().is_empty() {
        bail!("Import requires a separate decryption passphrase that cannot be empty");
    }

    if !opts.input_path.exists() {
        bail!("Import file does not exist: {}", opts.input_path.display());
    }

    let encrypted_data = fs::read(&opts.input_path)
        .with_context(|| format!("Failed to read backup file: {}", opts.input_path.display()))?;
    let archive = decrypt_archive(&encrypted_data, &opts.password)?;

    // 在任何备份、清理或写入前确认目标引擎可写且帧格式正确。
    ensure_import_target_usable(local_crypto)?;

    let mut selected: Vec<(&String, &AppArchiveData)> = archive
        .apps
        .iter()
        .filter(|(agent, _)| {
            opts.target_agents
                .as_ref()
                .map(|targets| targets.contains(agent))
                .unwrap_or(true)
        })
        .collect();
    selected.sort_by(|a, b| a.0.cmp(b.0));

    // 全部预检 + 恢复包构造均在内存中完成，任何一项失败都不会留下半成品备份。
    let mut prepared = Vec::with_capacity(selected.len());
    for (agent, app_data) in selected {
        prepared.push(prepare_agent_import(opts, agent, app_data, local_crypto)?);
    }

    let mut imported_agents = Vec::new();
    let mut agent_details = std::collections::HashMap::new();
    let mut total_accounts = 0;
    let mut total_new = 0;
    let mut total_merged = 0;
    let mut backup_dirs = Vec::new();
    let mut backup_paths = Vec::new();
    let mut cleaned_agents = Vec::new();

    let mut rollbacks = Vec::new();
    let mut created_backups = Vec::new();

    for item in &prepared {
        let rollback = match AgentRollback::capture(&item.store) {
            Ok(value) => value,
            Err(error) => return rollback_import(&rollbacks, &created_backups, error),
        };
        rollbacks.push(rollback);

        if let Some(backup) = &item.backup {
            if let Err(error) = create_private_dir(&backup.dir) {
                return rollback_import(&rollbacks, &created_backups, error);
            }
            created_backups.push(backup.dir.clone());
            if let Err(error) = atomic_write(&backup.file, &backup.bytes) {
                return rollback_import(&rollbacks, &created_backups, error);
            }
            if let Err(error) = verify_backup_file(backup, &opts.password) {
                return rollback_import(&rollbacks, &created_backups, error);
            }
        }

        if item.clean_required {
            let keep_backup = item.backup.as_ref().map(|backup| backup.dir.as_path());
            if let Err(error) = remove_agent_state(&item.store, keep_backup) {
                return rollback_import(&rollbacks, &created_backups, error);
            }
        }

        if let Err(error) = fs::create_dir_all(&item.agent_dir) {
            return rollback_import(
                &rollbacks,
                &created_backups,
                anyhow::Error::new(error)
                    .context(format!("Failed to create app directory: {}", item.agent)),
            );
        }

        for (key, raw) in &item.credentials {
            if let Err(error) = item.store.write_account(key, raw, local_crypto) {
                return rollback_import(&rollbacks, &created_backups, error);
            }
        }

        if let Err(error) = item.store.save_registry(&item.updated_registry) {
            return rollback_import(&rollbacks, &created_backups, error);
        }

        for (key, raw) in &item.credentials {
            match item.store.read_account(key, local_crypto) {
                Ok(loaded) if loaded == *raw => {}
                Ok(_) => {
                    return rollback_import(
                        &rollbacks,
                        &created_backups,
                        anyhow::anyhow!(
                            "Post-import verification failed: account '{}' content does not match",
                            key
                        ),
                    );
                }
                Err(error) => {
                    return rollback_import(&rollbacks, &created_backups, error);
                }
            }
        }
        if let Err(error) = item.store.load_registry() {
            return rollback_import(&rollbacks, &created_backups, error);
        }

        if let Some(backup) = &item.backup {
            backup_dirs.push(backup.dir.clone());
            backup_paths.push(backup.file.clone());
        }
        if item.clean_required {
            cleaned_agents.push(item.agent.clone());
        }

        let app_total = item.app_new + item.app_merged;
        if app_total > 0 {
            total_accounts += app_total;
            total_new += item.app_new;
            total_merged += item.app_merged;
            imported_agents.push(item.agent.clone());
            agent_details.insert(item.agent.clone(), (item.app_new, item.app_merged));
        }
    }

    Ok(ImportReport {
        imported_agents,
        agent_details,
        total_accounts,
        total_new,
        total_merged,
        backup_dirs,
        backup_paths,
        cleaned_agents,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{snapshot_aes_scheme, Account, Registry};
    use chrono::Utc;
    use tempfile::tempdir;

    #[test]
    fn options_debug_redacts_passwords() {
        let export = ExportOptions::new(
            PathBuf::from("/tmp/synthetic-ags"),
            PathBuf::from("/tmp/synthetic-ags/out.agx"),
            "synthetic-export-passphrase",
            vec!["codex".to_string()],
        );
        let import = ImportOptions::new(
            PathBuf::from("/tmp/synthetic-ags"),
            PathBuf::from("/tmp/synthetic-ags/in.agx"),
            "synthetic-import-passphrase",
        );
        let export_debug = format!("{export:?}");
        let import_debug = format!("{import:?}");
        assert!(export_debug.contains("<REDACTED>"));
        assert!(import_debug.contains("<REDACTED>"));
        assert!(!export_debug.contains("synthetic-export-passphrase"));
        assert!(!import_debug.contains("synthetic-import-passphrase"));
    }

    #[test]
    fn rollback_failure_preserves_recovery_backup_for_manual_recovery() {
        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().join("synthetic-agent"));
        fs::create_dir_all(store.registry_path()).unwrap();

        let backup_dir = store.backups_dir().join("pre_import_synthetic");
        create_private_dir(&backup_dir).unwrap();
        let recovery_file = backup_dir.join("recovery.agx");
        atomic_write(&recovery_file, b"synthetic encrypted recovery bundle").unwrap();

        let rollback = AgentRollback {
            store: store.clone(),
            registry: Some(b"synthetic registry".to_vec()),
            accounts: BTreeMap::new(),
            backups: BTreeMap::new(),
        };

        let error = rollback_import(
            &[rollback],
            std::slice::from_ref(&backup_dir),
            anyhow::anyhow!("synthetic import failure"),
        )
        .unwrap_err();

        assert!(recovery_file.exists());
        assert!(backup_dir.exists());
        let message = error.to_string();
        assert!(message.contains("rollback was incomplete"));
        assert!(message.contains("Recovery bundles retained"));
        assert!(message.contains(&backup_dir.display().to_string()));
    }

    #[test]
    fn test_pbkdf2_sha256_vectors() {
        // 标准 PBKDF2-HMAC-SHA256 测试向量 (dkLen = 32)
        // Vector 1: c = 1
        let key1 = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        assert_eq!(
            hex::encode(key1),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );

        // Vector 2: c = 2
        let key2 = pbkdf2_hmac_sha256(b"password", b"salt", 2);
        assert_eq!(
            hex::encode(key2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );

        // Vector 3: c = 4096
        let key4096 = pbkdf2_hmac_sha256(b"password", b"salt", 4096);
        assert_eq!(
            hex::encode(key4096),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
    }

    fn sample_archive() -> ExportArchive {
        let mut archive = ExportArchive::new();

        let mut codex_registry = crate::vault::Registry::default();
        codex_registry.accounts.push(crate::vault::Account {
            key: "codex:user-1".to_string(),
            alias: Some("work".to_string()),
            email: "work@example.com".to_string(),
            plan: Some("Pro".to_string()),
            mode: Some("oauth".to_string()),
            added_at: Utc::now(),
            updated_at: None,
        });
        codex_registry.active = Some("codex:user-1".to_string());

        let mut codex_data = AppArchiveData::new(codex_registry);
        codex_data.insert_credential("codex:user-1", b"{\"access_token\":\"secret-token-123\"}");

        archive.apps.insert("codex".to_string(), codex_data);
        archive
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let original = sample_archive();
        let password = "MySecurePassword123!@#";

        let encrypted = encrypt_archive(&original, password).expect("Encryption should succeed");

        // 校验文件头魔数与版本
        assert_eq!(&encrypted[..7], ARCHIVE_MAGIC);
        assert_eq!(encrypted[7], ARCHIVE_VERSION);
        assert!(encrypted.len() > HEADER_LEN);

        // 解密
        let decrypted = decrypt_archive(&encrypted, password).expect("Decryption should succeed");
        assert_eq!(decrypted.format_version, original.format_version);
        assert_eq!(decrypted.exported_at, original.exported_at);
        assert_eq!(decrypted.cli_version, original.cli_version);
        assert_eq!(decrypted.apps.len(), original.apps.len());

        let dec_app = decrypted.apps.get("codex").expect("codex app must exist");
        let orig_app = original.apps.get("codex").expect("codex app must exist");
        assert_eq!(dec_app.registry.accounts, orig_app.registry.accounts);
        assert_eq!(dec_app.registry.active, orig_app.registry.active);
        assert_eq!(dec_app.accounts, orig_app.accounts);

        // 校验凭证提取
        let codex_app = decrypted.apps.get("codex").expect("codex app must exist");
        let raw_cred = codex_app
            .get_credential("codex:user-1")
            .expect("credential should exist")
            .expect("credential should decode");
        assert_eq!(raw_cred, b"{\"access_token\":\"secret-token-123\"}");
    }

    #[test]
    fn test_decrypt_wrong_password() {
        let original = sample_archive();
        let encrypted = encrypt_archive(&original, "correct-password").unwrap();

        let err = decrypt_archive(&encrypted, "wrong-password").unwrap_err();
        assert!(
            err.to_string()
                .contains("Incorrect password or backup file is corrupted"),
            "Error was: {}",
            err
        );
    }

    #[test]
    fn test_decrypt_tampered_data() {
        let original = sample_archive();
        let password = "test-password";
        let mut encrypted = encrypt_archive(&original, password).unwrap();

        // 篡改密文最后一个字节
        let last_idx = encrypted.len() - 1;
        encrypted[last_idx] ^= 0xff;

        let err = decrypt_archive(&encrypted, password).unwrap_err();
        assert!(
            err.to_string()
                .contains("Incorrect password or backup file is corrupted"),
            "Error was: {}",
            err
        );
    }

    #[test]
    fn test_decrypt_invalid_magic() {
        let original = sample_archive();
        let password = "test-password";
        let mut encrypted = encrypt_archive(&original, password).unwrap();

        // 破坏魔数
        encrypted[0] = b'X';
        let err = decrypt_archive(&encrypted, password).unwrap_err();
        assert!(
            err.to_string().contains("header magic mismatch"),
            "Error was: {}",
            err
        );
    }

    #[test]
    fn test_decrypt_unsupported_version() {
        let original = sample_archive();
        let password = "test-password";
        let mut encrypted = encrypt_archive(&original, password).unwrap();

        // 破坏版本字节
        encrypted[7] = 0x99;
        let err = decrypt_archive(&encrypted, password).unwrap_err();
        assert!(
            err.to_string().contains("Unsupported backup version"),
            "Error was: {}",
            err
        );
    }

    #[test]
    fn test_decrypt_truncated_data() {
        let short_data = b"AGSEXP1";
        let err = decrypt_archive(short_data, "pass").unwrap_err();
        assert!(
            err.to_string().contains("data too short"),
            "Error was: {}",
            err
        );
    }

    fn env_provider(key: &str) -> crate::crypto::env::EnvCryptoProvider {
        crate::crypto::env::EnvCryptoProvider::with_explicit_key(Some(key))
    }

    fn assert_no_plaintext_in_tree(root: &Path, secrets: &[&[u8]]) {
        fn assert_file(path: &Path, secrets: &[&[u8]]) {
            let bytes = fs::read(path).unwrap();
            for secret in secrets {
                assert!(
                    !bytes.windows(secret.len()).any(|window| window == *secret),
                    "Synthetic plaintext test credential must not be written to disk: {}",
                    path.display()
                );
            }
        }
        fn visit(dir: &Path, secrets: &[&[u8]]) {
            if !dir.exists() {
                return;
            }
            for entry in fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    visit(&path, secrets);
                } else if path.is_file() {
                    assert_file(&path, secrets);
                }
            }
        }
        if root.is_file() {
            assert_file(root, secrets);
        } else {
            visit(root, secrets);
        }
    }

    struct FailingProvider;

    impl CryptoProvider for FailingProvider {
        fn name(&self) -> &'static str {
            "system"
        }

        fn description(&self) -> String {
            "system [AES-256-GCM: synthetic key configured]".to_string()
        }

        fn is_encrypted_configured(&self) -> bool {
            true
        }

        fn encrypt(&self, _plaintext: &[u8]) -> Result<Vec<u8>> {
            bail!("synthetic OS credential store unavailable")
        }

        fn decrypt(&self, _ciphertext: &[u8]) -> Result<Vec<u8>> {
            bail!("synthetic OS credential store unavailable")
        }
    }

    #[test]
    fn test_export_import_roundtrip() {
        let dir = tempdir().unwrap();
        let src_base_dir = dir.path().join("src_machine");
        let source_crypto = env_provider("synthetic-source-key-001");
        let target_crypto = env_provider("synthetic-target-key-002");

        // 1. 源端使用 env 加密写入 codex 与 agy 合成账号。
        let codex_dir = src_base_dir.join("codex");
        let codex_store = Store::new(codex_dir);
        let codex_key = "codex:user-test";
        let codex_secret = b"{\"token\":\"synthetic-codex-token-001\"}";
        codex_store
            .write_account(codex_key, codex_secret, &source_crypto)
            .unwrap();

        let mut codex_reg = codex_store.load_registry().unwrap();
        codex_reg.upsert(Account {
            key: codex_key.to_string(),
            alias: Some("myalias".to_string()),
            email: "synthetic-codex@example.com".to_string(),
            plan: Some("pro".to_string()),
            mode: Some("oauth".to_string()),
            added_at: Utc::now(),
            updated_at: None,
        });
        codex_store.save_registry(&codex_reg).unwrap();

        let agy_store = Store::new(src_base_dir.join("agy"));
        let agy_key = "agy:user-test";
        let agy_secret = b"{\"token\":\"synthetic-agy-token-002\"}";
        agy_store
            .write_account(agy_key, agy_secret, &source_crypto)
            .unwrap();
        let mut agy_reg = agy_store.load_registry().unwrap();
        agy_reg.upsert(Account {
            key: agy_key.to_string(),
            alias: Some("agyalias".to_string()),
            email: "synthetic-agy@example.com".to_string(),
            plan: None,
            mode: None,
            added_at: Utc::now(),
            updated_at: None,
        });
        agy_store.save_registry(&agy_reg).unwrap();

        // 2. 导出文件必须是独立口令加密容器，不能出现明文凭据。
        let export_file = dir.path().join("backup.agx");
        let export_report = run_export_with_crypto(
            &ExportOptions {
                base_dir: src_base_dir.clone(),
                output_path: export_file.clone(),
                password: "synthetic-export-pass-123".to_string(),
                target_agents: vec!["codex".to_string(), "agy".to_string()],
            },
            &source_crypto,
        )
        .unwrap();

        assert_eq!(export_report.total_accounts, 2);
        assert_eq!(export_report.exported_agents.len(), 2);
        let exported_bytes = fs::read(&export_file).unwrap();
        assert!(exported_bytes.starts_with(ARCHIVE_MAGIC));
        assert_no_plaintext_in_tree(
            &src_base_dir,
            &[codex_secret.as_slice(), agy_secret.as_slice()],
        );
        assert_no_plaintext_in_tree(
            &export_file,
            &[codex_secret.as_slice(), agy_secret.as_slice()],
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&export_file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        // 3. 目标机器使用不同的环境密钥，并已有本地账号。
        let dest_base_dir = dir.path().join("dest_machine");
        let dest_codex_dir = dest_base_dir.join("codex");
        let dest_codex_store = Store::new(dest_codex_dir.clone());
        let initial_secret = b"{\"token\":\"synthetic-initial-token-003\"}";
        dest_codex_store
            .write_account("codex:old-user", initial_secret, &target_crypto)
            .unwrap();
        let mut initial_reg = dest_codex_store.load_registry().unwrap();
        initial_reg.upsert(Account {
            key: "codex:old-user".to_string(),
            alias: Some("old".to_string()),
            email: "synthetic-old@example.com".to_string(),
            plan: None,
            mode: None,
            added_at: Utc::now(),
            updated_at: None,
        });
        dest_codex_store.save_registry(&initial_reg).unwrap();

        let original_snapshot = dest_codex_store
            .read_account_ciphertext("codex:old-user")
            .unwrap();
        let original_registry = fs::read(dest_codex_store.registry_path()).unwrap();

        // 4. 错误密码失败且不能改动目标或生成备份。
        let err = run_import_with_crypto(
            &ImportOptions {
                base_dir: dest_base_dir.clone(),
                input_path: export_file.clone(),
                password: "wrong-synthetic-password".to_string(),
                target_agents: None,
                clean_incompatible: false,
                overwrite: true,
            },
            &target_crypto,
        )
        .unwrap_err();
        assert!(!err.to_string().contains("synthetic"));
        assert_eq!(
            fs::read(dest_codex_store.registry_path()).unwrap(),
            original_registry
        );
        assert_eq!(
            dest_codex_store
                .read_account_ciphertext("codex:old-user")
                .unwrap(),
            original_snapshot
        );
        assert!(!dest_codex_dir.join("backups").exists());

        // 5. 正确密码导入，目标引擎重新加密。
        let import_report = run_import_with_crypto(
            &ImportOptions {
                base_dir: dest_base_dir.clone(),
                input_path: export_file.clone(),
                password: "synthetic-export-pass-123".to_string(),
                target_agents: None,
                clean_incompatible: false,
                overwrite: true,
            },
            &target_crypto,
        )
        .unwrap();

        assert_eq!(import_report.total_accounts, 2);
        assert!(import_report.imported_agents.contains(&"codex".to_string()));
        assert!(import_report.imported_agents.contains(&"agy".to_string()));

        assert_eq!(
            dest_codex_store
                .read_account(codex_key, &target_crypto)
                .unwrap(),
            codex_secret
        );
        let dest_agy_store = Store::new(dest_base_dir.join("agy"));
        assert_eq!(
            dest_agy_store
                .read_account(agy_key, &target_crypto)
                .unwrap(),
            agy_secret
        );
        assert_eq!(
            dest_codex_store
                .read_account("codex:old-user", &target_crypto)
                .unwrap(),
            initial_secret
        );

        // 新写入的导入账号必须使用目标加密帧，而非旧 key 或明文。
        let imported_ciphertext = dest_codex_store.read_account_ciphertext(codex_key).unwrap();
        assert_eq!(
            classify_snapshot(&imported_ciphertext),
            SnapshotFrame::AesV1
        );
        assert_eq!(snapshot_aes_scheme(&imported_ciphertext), Some(2));

        // 6. 预导入快照是独立口令加密的便携归档，目录内不得出现明文 registry 或凭据。
        let backups_dir = dest_codex_dir.join("backups");
        let pre_import_entries: Vec<_> = fs::read_dir(&backups_dir)
            .unwrap()
            .flatten()
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .map(|name| name.starts_with("pre_import_"))
                    .unwrap_or(false)
            })
            .collect();
        assert_eq!(pre_import_entries.len(), 1);
        let pre_import_dir = pre_import_entries[0].path();
        assert!(!pre_import_dir.join("registry.json").exists());
        let recovery_file = pre_import_dir.join("recovery.agx");
        assert!(recovery_file.exists());
        assert_no_plaintext_in_tree(
            &pre_import_dir,
            &[initial_secret.as_slice(), codex_secret.as_slice()],
        );
        let backup_archive = decrypt_archive(
            &fs::read(&recovery_file).unwrap(),
            "synthetic-export-pass-123",
        )
        .unwrap();
        let backup_app = backup_archive.apps.get("codex").unwrap();
        assert_eq!(
            backup_app.registry.accounts[0].email,
            "synthetic-old@example.com"
        );
        assert_eq!(
            backup_app
                .get_credential("codex:old-user")
                .unwrap()
                .unwrap(),
            initial_secret
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&recovery_file).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&pre_import_dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }

        // 7. 预导入归档可在另一台机器、另一把本机密钥下恢复旧账号，证明不依赖本机钥匙串。
        let restore_base_dir = dir.path().join("restore_machine");
        let restore_crypto = env_provider("synthetic-restore-key-003");
        let restore_report = run_import_with_crypto(
            &ImportOptions {
                base_dir: restore_base_dir.clone(),
                input_path: recovery_file,
                password: "synthetic-export-pass-123".to_string(),
                target_agents: Some(vec!["codex".to_string()]),
                clean_incompatible: false,
                overwrite: true,
            },
            &restore_crypto,
        )
        .unwrap();
        assert_eq!(restore_report.total_accounts, 1);
        let restored_store = Store::new(restore_base_dir.join("codex"));
        assert_eq!(
            restored_store
                .read_account("codex:old-user", &restore_crypto)
                .unwrap(),
            initial_secret
        );
    }

    #[test]
    fn test_import_incompatible_data_clean() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path().to_path_buf();
        let source_crypto = env_provider("synthetic-source-key-clean");
        let target_crypto = env_provider("synthetic-target-key-clean");

        // 构造一个目标目录下损坏的 registry.json。
        let codex_dir = base_dir.join("codex");
        fs::create_dir_all(&codex_dir).unwrap();
        fs::write(codex_dir.join("registry.json"), b"corrupted-invalid-json").unwrap();

        assert!(matches!(
            check_agent_compatibility(&codex_dir, &target_crypto),
            CompatibilityStatus::Incompatible(_)
        ));

        // 导出合法的合成数据包。
        let src_dir = dir.path().join("src_machine");
        let src_store = Store::new(src_dir.join("codex"));
        let synthetic_secret = b"{\"token\":\"synthetic-clean-import-token\"}";
        src_store
            .write_account("codex:acc", synthetic_secret, &source_crypto)
            .unwrap();
        let mut reg = src_store.load_registry().unwrap();
        reg.upsert(Account {
            key: "codex:acc".to_string(),
            alias: None,
            email: "synthetic-clean@example.com".to_string(),
            plan: None,
            mode: None,
            added_at: Utc::now(),
            updated_at: None,
        });
        src_store.save_registry(&reg).unwrap();

        let export_file = dir.path().join("data.agx");
        run_export_with_crypto(
            &ExportOptions {
                base_dir: src_dir,
                output_path: export_file.clone(),
                password: "synthetic-clean-pass".to_string(),
                target_agents: vec!["codex".to_string()],
            },
            &source_crypto,
        )
        .unwrap();

        let opts = ImportOptions {
            base_dir: base_dir.clone(),
            input_path: export_file.clone(),
            password: "synthetic-clean-pass".to_string(),
            target_agents: None,
            clean_incompatible: false,
            overwrite: true,
        };
        let err = run_import_with_crypto(&opts, &target_crypto).unwrap_err();
        assert!(!err.to_string().contains("synthetic"));
        assert_eq!(
            fs::read(codex_dir.join("registry.json")).unwrap(),
            b"corrupted-invalid-json"
        );
        assert!(!codex_dir.join("backups").exists());

        let report = run_import_with_crypto(
            &ImportOptions {
                clean_incompatible: true,
                ..opts
            },
            &target_crypto,
        )
        .unwrap();

        assert_eq!(report.total_accounts, 1);
        assert_eq!(report.cleaned_agents, vec!["codex"]);
        assert_eq!(report.backup_dirs.len(), 1);
        assert_eq!(report.backup_paths.len(), 1);

        // 不兼容旧数据只以独立口令加密恢复包保存，不残留明文 registry 或凭据。
        let backup_dir = &report.backup_dirs[0];
        assert!(!backup_dir.join("registry.json").exists());
        let recovery_file = backup_dir.join("recovery.agsrec");
        assert!(recovery_file.exists());
        assert_no_plaintext_in_tree(
            backup_dir,
            &[
                b"corrupted-invalid-json".as_slice(),
                synthetic_secret.as_slice(),
            ],
        );
        let recovery =
            decrypt_recovery_bundle(&fs::read(&recovery_file).unwrap(), "synthetic-clean-pass")
                .unwrap();
        assert_eq!(
            recovery.get_file("registry.json").unwrap().unwrap(),
            b"corrupted-invalid-json"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&recovery_file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let store = Store::new(codex_dir);
        let new_reg = store.load_registry().unwrap();
        assert_eq!(new_reg.accounts[0].email, "synthetic-clean@example.com");
        assert_eq!(
            store.read_account("codex:acc", &target_crypto).unwrap(),
            synthetic_secret
        );
    }

    #[test]
    fn test_import_incompatible_different_key_with_clean() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path().to_path_buf();
        let old_crypto = env_provider("synthetic-old-key-111");
        let target_crypto = env_provider("synthetic-new-key-222");
        let source_crypto = env_provider("synthetic-source-export-key");

        // 1. 目标端已有使用旧密钥加密的账号。
        let codex_dir = base_dir.join("codex");
        let store = Store::new(codex_dir.clone());
        let old_key = "codex:old-acc";
        let old_secret = b"{\"token\":\"synthetic-old-encrypted-secret\"}";
        store
            .write_account(old_key, old_secret, &old_crypto)
            .unwrap();
        let old_snapshot_bytes = store.read_account_ciphertext(old_key).unwrap();
        let mut reg = store.load_registry().unwrap();
        reg.upsert(Account {
            key: old_key.to_string(),
            alias: Some("oldalias".to_string()),
            email: "synthetic-old-diff@example.com".to_string(),
            plan: None,
            mode: None,
            added_at: Utc::now(),
            updated_at: None,
        });
        store.save_registry(&reg).unwrap();

        let compat = check_agent_compatibility(&codex_dir, &target_crypto);
        match compat {
            CompatibilityStatus::Incompatible(reason) => {
                assert!(
                    reason.contains("cannot be decrypted with the current local key or engine"),
                    "Reason was: {}",
                    reason
                );
            }
            other => panic!("Expected Incompatible, got {:?}", other),
        }

        // 2. 准备源机器导出包。
        let src_dir = dir.path().join("src_machine");
        let src_store = Store::new(src_dir.join("codex"));
        let new_key = "codex:imported-acc";
        let new_secret = b"{\"token\":\"synthetic-new-imported-secret\"}";
        src_store
            .write_account(new_key, new_secret, &source_crypto)
            .unwrap();
        let mut src_reg = src_store.load_registry().unwrap();
        src_reg.upsert(Account {
            key: new_key.to_string(),
            alias: Some("newalias".to_string()),
            email: "synthetic-new-imported@example.com".to_string(),
            plan: None,
            mode: None,
            added_at: Utc::now(),
            updated_at: None,
        });
        src_store.save_registry(&src_reg).unwrap();

        let export_file = dir.path().join("package.agx");
        run_export_with_crypto(
            &ExportOptions {
                base_dir: src_dir,
                output_path: export_file.clone(),
                password: "synthetic-export-password-999".to_string(),
                target_agents: vec!["codex".to_string()],
            },
            &source_crypto,
        )
        .unwrap();

        let base_opts = ImportOptions {
            base_dir: base_dir.clone(),
            input_path: export_file.clone(),
            password: "synthetic-export-password-999".to_string(),
            target_agents: None,
            clean_incompatible: false,
            overwrite: true,
        };
        assert!(run_import_with_crypto(&base_opts, &target_crypto).is_err());
        assert_eq!(
            store.read_account_ciphertext(old_key).unwrap(),
            old_snapshot_bytes
        );

        let report = run_import_with_crypto(
            &ImportOptions {
                clean_incompatible: true,
                ..base_opts
            },
            &target_crypto,
        )
        .unwrap();

        assert_eq!(report.total_accounts, 1);
        assert_eq!(report.cleaned_agents, vec!["codex"]);
        assert_eq!(report.backup_dirs.len(), 1);

        // 旧密文按原始字节保存在独立口令恢复包中，backup 目录本身不出现明文。
        let backup_dir = &report.backup_dirs[0];
        assert!(!backup_dir.join("registry.json").exists());
        let recovery_file = backup_dir.join("recovery.agsrec");
        let recovery = decrypt_recovery_bundle(
            &fs::read(&recovery_file).unwrap(),
            "synthetic-export-password-999",
        )
        .unwrap();
        let backed_registry =
            String::from_utf8(recovery.get_file("registry.json").unwrap().unwrap()).unwrap();
        assert!(backed_registry.contains("synthetic-old-diff@example.com"));
        let backed_snapshots: Vec<_> = recovery
            .files
            .keys()
            .filter(|path| path.starts_with("accounts/"))
            .collect();
        assert_eq!(backed_snapshots.len(), 1);
        assert_eq!(
            recovery.get_file(backed_snapshots[0]).unwrap().unwrap(),
            old_snapshot_bytes
        );
        assert_no_plaintext_in_tree(backup_dir, &[old_secret.as_slice(), new_secret.as_slice()]);

        assert!(!store.has_account(old_key));
        let loaded = store.read_account(new_key, &target_crypto).unwrap();
        assert_eq!(loaded, new_secret);
        let final_reg = store.load_registry().unwrap();
        assert_eq!(final_reg.accounts.len(), 1);
        assert_eq!(
            final_reg.accounts[0].email,
            "synthetic-new-imported@example.com"
        );
    }

    #[test]
    fn test_import_rejects_insecure_or_unavailable_target_without_changes() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path().join("dest_machine");
        let source_crypto = env_provider("synthetic-source-key-fail");
        let target_crypto = env_provider("synthetic-target-key-fail");

        let src_dir = dir.path().join("src_machine");
        let src_store = Store::new(src_dir.join("codex"));
        let secret = b"{\"token\":\"synthetic-failing-target-secret\"}";
        src_store
            .write_account("codex:acc", secret, &source_crypto)
            .unwrap();
        let mut reg = src_store.load_registry().unwrap();
        reg.upsert(Account {
            key: "codex:acc".to_string(),
            alias: None,
            email: "synthetic-fail@example.com".to_string(),
            plan: None,
            mode: None,
            added_at: Utc::now(),
            updated_at: None,
        });
        src_store.save_registry(&reg).unwrap();
        let export_file = dir.path().join("fail.agx");
        run_export_with_crypto(
            &ExportOptions {
                base_dir: src_dir,
                output_path: export_file.clone(),
                password: "synthetic-fail-pass".to_string(),
                target_agents: vec!["codex".to_string()],
            },
            &source_crypto,
        )
        .unwrap();

        // 目标已有本地账号，验证失败时字节级不变且不创建 backups/。
        let dest_store = Store::new(base_dir.join("codex"));
        let existing_secret = b"{\"token\":\"synthetic-existing-secret\"}";
        dest_store
            .write_account("codex:existing", existing_secret, &target_crypto)
            .unwrap();
        let mut existing_reg = dest_store.load_registry().unwrap();
        existing_reg.upsert(Account {
            key: "codex:existing".to_string(),
            alias: None,
            email: "synthetic-existing@example.com".to_string(),
            plan: None,
            mode: None,
            added_at: Utc::now(),
            updated_at: None,
        });
        dest_store.save_registry(&existing_reg).unwrap();
        let before_registry = fs::read(dest_store.registry_path()).unwrap();
        let before_snapshot = dest_store
            .read_account_ciphertext("codex:existing")
            .unwrap();

        let opts = ImportOptions {
            base_dir: base_dir.clone(),
            input_path: export_file.clone(),
            password: "synthetic-fail-pass".to_string(),
            target_agents: None,
            clean_incompatible: false,
            overwrite: true,
        };

        let err = run_import_with_crypto(&opts, &FailingProvider).unwrap_err();
        assert!(
            err.to_string().contains("credential store") || err.to_string().contains("write"),
            "unexpected error: {err:#}"
        );
        assert!(!err.to_string().contains("synthetic"));
        assert_eq!(
            fs::read(dest_store.registry_path()).unwrap(),
            before_registry
        );
        assert_eq!(
            dest_store
                .read_account_ciphertext("codex:existing")
                .unwrap(),
            before_snapshot
        );
        assert!(!base_dir.join("codex/backups").exists());

        let plain = CryptoManager::create_provider(Some("plain"), None);
        let mut plain_opts = opts.clone();
        plain_opts.clean_incompatible = true;
        let report = run_import_with_crypto(&plain_opts, &*plain).unwrap();
        assert_eq!(report.total_accounts, 1);
        let imported = dest_store.read_account("codex:acc", &*plain).unwrap();
        assert_eq!(imported, secret);
        let imported_ciphertext = dest_store.read_account_ciphertext("codex:acc").unwrap();
        assert_eq!(
            classify_snapshot(&imported_ciphertext),
            SnapshotFrame::Plaintext
        );
    }

    #[test]
    fn test_recovery_bundle_roundtrip_and_tamper() {
        let mut bundle = RecoveryBundle::new("codex");
        bundle.insert_file("registry.json", b"synthetic-registry");
        bundle.insert_file("accounts/synthetic.json", b"synthetic-ciphertext");

        let encrypted = encrypt_recovery_bundle(&bundle, "synthetic-recovery-pass").unwrap();
        assert!(encrypted.starts_with(RECOVERY_MAGIC));
        let decrypted = decrypt_recovery_bundle(&encrypted, "synthetic-recovery-pass").unwrap();
        assert_eq!(decrypted, bundle);

        assert!(decrypt_recovery_bundle(&encrypted, "wrong-pass").is_err());
        let mut tampered = encrypted;
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(decrypt_recovery_bundle(&tampered, "synthetic-recovery-pass").is_err());
    }

    #[test]
    fn test_restore_recovery_bundle_migrates_snapshots_and_rejects_unsafe_target() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path().join("target_machine");
        let target_crypto = env_provider("synthetic-recovery-target-key");

        let old_crypto = env_provider("synthetic-recovery-old-key");
        let secret = b"{\"token\":\"synthetic-recovery-secret\"}";

        let mut bundle = RecoveryBundle::new("codex");
        let snapshot_id = "0123456789abcdef01234567";
        bundle.insert_file(format!("accounts/{}.json", snapshot_id), secret);
        let mut registry = Registry::default();
        registry.accounts.push(crate::vault::Account {
            key: "codex:synthetic".to_string(),
            alias: Some("synthetic".to_string()),
            email: "synthetic@example.invalid".to_string(),
            plan: None,
            mode: None,
            added_at: Utc::now(),
            updated_at: None,
        });
        registry.active = Some("codex:synthetic".to_string());
        let snapshot_id = recovery_file_id_for_key("codex:synthetic");
        bundle.files.clear();
        bundle.insert_file(format!("accounts/{}.json", snapshot_id), secret);
        bundle.insert_file("registry.json", &serde_json::to_vec(&registry).unwrap());
        let recovery_file = dir.path().join("recovery.agsrec");
        atomic_write(
            &recovery_file,
            &encrypt_recovery_bundle(&bundle, "synthetic-recovery-pass").unwrap(),
        )
        .unwrap();

        let target_store = Store::new(base_dir.join("codex"));
        // 先用非法路径验证：必须在创建目标目录和备份之前失败。
        let mut invalid_bundle = RecoveryBundle::new("codex");
        invalid_bundle.insert_file("accounts/not-a-snapshot.json", secret);
        let invalid_file = dir.path().join("invalid-recovery.agsrec");
        atomic_write(
            &invalid_file,
            &encrypt_recovery_bundle(&invalid_bundle, "synthetic-recovery-pass").unwrap(),
        )
        .unwrap();
        assert!(restore_recovery_bundle_with_crypto(
            &base_dir,
            &invalid_file,
            "synthetic-recovery-pass",
            &target_crypto
        )
        .is_err());
        assert!(!base_dir.join("codex").exists());

        let plain_target = crate::crypto::plain::PlaintextCryptoProvider;
        let plain_report = restore_recovery_bundle_with_crypto(
            &base_dir,
            &recovery_file,
            "synthetic-recovery-pass",
            &plain_target,
        )
        .unwrap();
        assert_eq!(plain_report.restored_files, 1);
        let snapshot_id = recovery_file_id_for_key("codex:synthetic");
        let plain_path = target_store
            .accounts_dir()
            .join(format!("{}.json", snapshot_id));
        let plain_bytes = fs::read(&plain_path).unwrap();
        assert_eq!(classify_snapshot(&plain_bytes), SnapshotFrame::Plaintext);
        assert_eq!(plain_target.decrypt(&plain_bytes).unwrap(), secret);

        let report = restore_recovery_bundle_with_crypto(
            &base_dir,
            &recovery_file,
            "synthetic-recovery-pass",
            &target_crypto,
        )
        .unwrap();
        assert_eq!(report.restored_files, 1);
        let snapshot_id = recovery_file_id_for_key("codex:synthetic");
        let restored_path = target_store
            .accounts_dir()
            .join(format!("{}.json", snapshot_id));
        let restored = fs::read(&restored_path).unwrap();
        assert_eq!(classify_snapshot(&restored), SnapshotFrame::AesV1);
        assert_eq!(target_crypto.decrypt(&restored).unwrap(), secret);

        // 旧机器密钥产生的 AGSV1 快照没有原密钥时不能猜测或降级明文，
        // 应明确拒绝且不覆盖目标。
        let encrypted_old = old_crypto.encrypt(secret).unwrap();
        let mut keyed_bundle = RecoveryBundle::new("codex");
        keyed_bundle.insert_file("registry.json", &serde_json::to_vec(&registry).unwrap());
        keyed_bundle.insert_file(
            format!(
                "accounts/{}.json",
                recovery_file_id_for_key("codex:synthetic")
            ),
            &encrypted_old,
        );
        let keyed_file = dir.path().join("keyed-recovery.agsrec");
        atomic_write(
            &keyed_file,
            &encrypt_recovery_bundle(&keyed_bundle, "synthetic-recovery-pass").unwrap(),
        )
        .unwrap();
        let before = fs::read(&restored_path).unwrap();
        let error = restore_recovery_bundle_with_crypto(
            &base_dir,
            &keyed_file,
            "synthetic-recovery-pass",
            &target_crypto,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("cannot be decrypted with the current key")
                || format!("{error:#}").contains("Failed to decrypt snapshot in recovery bundle")
        );
        assert_eq!(
            fs::read(target_store.accounts_dir().join(format!(
                "{}.json",
                recovery_file_id_for_key("codex:synthetic")
            )))
            .unwrap(),
            before
        );
    }

    #[test]
    fn test_recovery_bundle_rejects_path_traversal_and_wrong_password() {
        let mut bundle = RecoveryBundle::new("codex");
        bundle.insert_file("../outside.json", b"synthetic");
        assert!(bundle.validate().is_err());

        let mut bundle = RecoveryBundle::new("codex");
        bundle.insert_file("accounts/0123456789abcdef01234567.json", b"synthetic");
        let encrypted = encrypt_recovery_bundle(&bundle, "synthetic-pass").unwrap();
        assert!(decrypt_recovery_bundle(&encrypted, "wrong-synthetic-pass").is_err());
    }

    #[test]
    fn test_check_agent_compatibility_scenarios() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path().to_path_buf();
        let plain_crypto = CryptoManager::create_provider(Some("plain"), None);

        // 1. 不存在的目录 -> Clean
        let non_exist = base_dir.join("non_exist");
        assert_eq!(
            check_agent_compatibility(&non_exist, &*plain_crypto),
            CompatibilityStatus::Clean
        );

        // 2. 空目录 -> Clean
        let empty_dir = base_dir.join("empty");
        fs::create_dir_all(&empty_dir).unwrap();
        assert_eq!(
            check_agent_compatibility(&empty_dir, &*plain_crypto),
            CompatibilityStatus::Clean
        );

        // 3. 有 accounts 文件但无 registry.json -> Incompatible
        let orphan_dir = base_dir.join("orphan");
        fs::create_dir_all(orphan_dir.join("accounts")).unwrap();
        fs::write(
            orphan_dir.join("accounts").join("orphan.json"),
            b"some data",
        )
        .unwrap();
        let compat = check_agent_compatibility(&orphan_dir, &*plain_crypto);
        assert!(matches!(compat, CompatibilityStatus::Incompatible(_)));

        // 4. registry.json 格式损坏 -> Incompatible
        let corrupt_dir = base_dir.join("corrupt");
        fs::create_dir_all(&corrupt_dir).unwrap();
        fs::write(corrupt_dir.join("registry.json"), b"not valid json").unwrap();
        let compat = check_agent_compatibility(&corrupt_dir, &*plain_crypto);
        assert!(matches!(compat, CompatibilityStatus::Incompatible(_)));

        // 5. registry.json 登记了账号但 snapshot 文件缺失 -> Incompatible
        let missing_snap_dir = base_dir.join("missing_snap");
        let store_missing = Store::new(missing_snap_dir.clone());
        let mut reg_missing = Registry::default();
        reg_missing.upsert(Account {
            key: "test:missing".to_string(),
            alias: None,
            email: "missing@example.com".to_string(),
            plan: None,
            mode: None,
            added_at: Utc::now(),
            updated_at: None,
        });
        store_missing.save_registry(&reg_missing).unwrap();
        let compat = check_agent_compatibility(&missing_snap_dir, &*plain_crypto);
        assert!(matches!(compat, CompatibilityStatus::Incompatible(_)));

        // 6. 正常已加密数据使用正确 key -> Compatible
        let valid_dir = base_dir.join("valid");
        let store_valid = Store::new(valid_dir.clone());
        let env_crypto = CryptoManager::create_provider(Some("env"), Some("test-key-abc"));
        store_valid
            .write_account("test:valid", b"secret", &*env_crypto)
            .unwrap();
        let mut reg_valid = Registry::default();
        reg_valid.upsert(Account {
            key: "test:valid".to_string(),
            alias: None,
            email: "valid@example.com".to_string(),
            plan: None,
            mode: None,
            added_at: Utc::now(),
            updated_at: None,
        });
        store_valid.save_registry(&reg_valid).unwrap();

        assert_eq!(
            check_agent_compatibility(&valid_dir, &*env_crypto),
            CompatibilityStatus::Compatible
        );

        // 7. 使用错误 key 检查正常数据 -> Incompatible
        let wrong_crypto = CryptoManager::create_provider(Some("env"), Some("wrong-key-xyz"));
        assert!(matches!(
            check_agent_compatibility(&valid_dir, &*wrong_crypto),
            CompatibilityStatus::Incompatible(_)
        ));

        // 8. registry 未登记但 accounts 目录遗留孤立快照 -> Incompatible
        let orphan_with_registry = base_dir.join("orphan_with_registry");
        let store_orphan = Store::new(orphan_with_registry.clone());
        store_orphan.save_registry(&Registry::default()).unwrap();
        atomic_write(
            &store_orphan.snapshot_path("orphan:legacy"),
            b"AGSPLAINsynthetic-orphan",
        )
        .unwrap();
        assert!(matches!(
            check_agent_compatibility(&orphan_with_registry, &*env_crypto),
            CompatibilityStatus::Incompatible(_)
        ));
    }
}
