//! 凭据快照在当前存储引擎之间的显式迁移。
//!
//! 迁移只处理 Agent Switch 自己的凭据目录：读取所有账号并完成解密校验后，
//! 使用目标 provider 重新封装并原子替换。任何无法解密、缺少密钥或目标引擎
//! 不可用的情况都会在写入前中止。

use crate::agent::SUPPORTED_AGENT_IDS;
use crate::archive::{ARCHIVE_MAGIC, RECOVERY_MAGIC};
use crate::config::{load_global_config, load_persisted_config, GlobalConfig};
use crate::crypto::env::EnvCryptoProvider;
use crate::crypto::plain::{PlaintextCryptoProvider, MAGIC_PLAIN};
use crate::crypto::system::SystemCryptoProvider;
use crate::crypto::{CryptoManager, CryptoProvider, StoreEngine};
use crate::util::atomic_write;
use crate::vault::{
    classify_snapshot, probe_provider_write, snapshot_aes_scheme, verify_provider_frame,
    SnapshotFrame, Store,
};
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationMode {
    Preview,
    Apply,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentMigrationPlan {
    pub agent: String,
    pub accounts: usize,
    pub already_secure: usize,
    pub needs_migration: usize,
    pub plaintext: usize,
    pub unframed: usize,
    pub legacy_encrypted: usize,
    pub legacy_encrypted_backups: usize,
    pub blocked: usize,
    pub orphan_snapshots: usize,
    pub missing_snapshots: usize,
    pub plaintext_backups: usize,
    pub issues: Vec<String>,
}

impl AgentMigrationPlan {
    fn new(agent: impl Into<String>) -> Self {
        Self {
            agent: agent.into(),
            accounts: 0,
            already_secure: 0,
            needs_migration: 0,
            plaintext: 0,
            unframed: 0,
            legacy_encrypted: 0,
            legacy_encrypted_backups: 0,
            blocked: 0,
            orphan_snapshots: 0,
            missing_snapshots: 0,
            plaintext_backups: 0,
            issues: Vec::new(),
        }
    }

    pub fn has_issues(&self) -> bool {
        !self.issues.is_empty() || self.blocked > 0 || self.missing_snapshots > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationPlan {
    pub target_provider: String,
    pub target_description: String,
    pub target_secure: bool,
    pub agents: Vec<AgentMigrationPlan>,
    pub total_accounts: usize,
    pub total_already_secure: usize,
    pub total_needs_migration: usize,
    pub total_blocked: usize,
    pub total_orphan_snapshots: usize,
    pub total_missing_snapshots: usize,
    pub total_plaintext_backups: usize,
    pub total_legacy_encrypted_backups: usize,
    pub issues: Vec<String>,
}

impl MigrationPlan {
    pub fn has_issues(&self) -> bool {
        !self.issues.is_empty()
            || self.total_blocked > 0
            || self.total_missing_snapshots > 0
            || self.agents.iter().any(AgentMigrationPlan::has_issues)
    }
}

#[derive(Debug, Clone)]
pub struct MigrationReport {
    pub plan: MigrationPlan,
    pub applied: bool,
    pub migrated_accounts: usize,
    pub migrated_orphans: usize,
    pub migrated_backups: usize,
}

/// 通过实际快照帧头识别出的当前存储方式，不触碰系统凭据库或解密内容。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedStorageSource {
    Plain,
    Env,
    System,
    Mixed,
    Empty,
    Unknown,
}

impl DetectedStorageSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Env => "env",
            Self::System => "system",
            Self::Mixed => "mixed",
            Self::Empty => "empty",
            Self::Unknown => "unknown",
        }
    }
}

/// `ags migrate` 的只读预览信息，包含当前实际存储方式与目标配置差异。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliMigrationPreview {
    pub plan: MigrationPlan,
    pub detected_source: DetectedStorageSource,
    pub source_provider: String,
    pub source_description: String,
    pub effective_provider: String,
    pub persisted_provider: Option<String>,
    pub same_engine: bool,
    pub config_needs_update: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceKind {
    AlreadySecure,
    Plaintext,
    Unframed,
    LegacyEncrypted,
    SystemEncrypted,
}

#[derive(Debug, Clone)]
struct FileWork {
    agent: String,
    path: PathBuf,
    original: Vec<u8>,
    kind: SourceKind,
    plaintext: Option<Vec<u8>>,
    is_backup: bool,
    is_orphan: bool,
}

struct MigrationWork {
    summary: MigrationPlan,
    files: Vec<FileWork>,
}

enum SnapshotClassification {
    AlreadySecure,
    NeedsMigration {
        kind: SourceKind,
        plaintext: Option<Vec<u8>>,
    },
    Blocked(String),
}

/// 使用当前配置解析目标 provider 和可选的旧 `AGS_KEY` 环境 provider，
/// 然后执行只读预览或显式迁移。
pub fn run_migration(base_dir: &Path, mode: MigrationMode) -> Result<MigrationReport> {
    let global_config = load_global_config(base_dir)?;
    let target = CryptoManager::create_provider(global_config.crypto_provider.as_deref(), None);
    let legacy_env = EnvCryptoProvider::new();
    let legacy = if legacy_env.has_key() {
        Some(&legacy_env as &dyn CryptoProvider)
    } else {
        None
    };

    match mode {
        MigrationMode::Preview => {
            let plan = preview_migration_with_providers(base_dir, &*target, legacy)?;
            Ok(MigrationReport {
                plan,
                applied: false,
                migrated_accounts: 0,
                migrated_orphans: 0,
                migrated_backups: 0,
            })
        }
        MigrationMode::Apply => apply_migration_with_providers(base_dir, &*target, legacy),
    }
}

/// 扫描快照帧头，识别当前实际存储方式。只读取本地文件，不访问密钥或系统凭据库。
pub fn detect_storage_source(base_dir: &Path) -> Result<DetectedStorageSource> {
    let mut kinds = BTreeSet::new();

    for agent_id in SUPPORTED_AGENT_IDS {
        let store = Store::new(base_dir.join(agent_id));
        let mut files = Vec::new();
        collect_files_recursive(&store.accounts_dir(), &mut files)?;
        collect_files_recursive(&store.backups_dir(), &mut files)?;
        files.sort();
        for path in files {
            let bytes = match fs::read(&path) {
                Ok(value) => value,
                Err(_) => continue,
            };
            if bytes.starts_with(ARCHIVE_MAGIC) || bytes.starts_with(RECOVERY_MAGIC) {
                continue;
            }
            let kind = match classify_snapshot(&bytes) {
                SnapshotFrame::Plaintext | SnapshotFrame::Unframed => "plain",
                SnapshotFrame::AesV1 => match snapshot_aes_scheme(&bytes) {
                    Some(1) => "system",
                    Some(2) => "env",
                    _ => "unknown",
                },
            };
            kinds.insert(kind);
        }
    }

    match kinds.len() {
        0 => Ok(DetectedStorageSource::Empty),
        1 => match *kinds.iter().next().unwrap_or(&"unknown") {
            "plain" => Ok(DetectedStorageSource::Plain),
            "env" => Ok(DetectedStorageSource::Env),
            "system" => Ok(DetectedStorageSource::System),
            _ => Ok(DetectedStorageSource::Unknown),
        },
        _ => Ok(DetectedStorageSource::Mixed),
    }
}

fn effective_provider_name(global_config: &GlobalConfig) -> String {
    match global_config.crypto_provider.as_deref() {
        None => StoreEngine::System.as_str().to_string(),
        Some(value) => StoreEngine::parse(value.trim())
            .map(|engine| engine.as_str().to_string())
            .unwrap_or_else(|_| value.trim().to_string()),
    }
}

fn persisted_provider_matches_target(
    persisted: Option<&GlobalConfig>,
    effective_provider: &str,
    target_name: &str,
) -> bool {
    let Some(persisted) = persisted else {
        return false;
    };
    let raw = persisted
        .crypto_provider
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    match raw {
        Some(value) => StoreEngine::parse(value)
            .map(|engine| engine.as_str() == target_name)
            .unwrap_or(false),
        // 缺少 crypto_provider 时，只有默认 system 且没有环境覆盖才无需写配置。
        None => effective_provider == target_name && target_name == StoreEngine::System.as_str(),
    }
}

fn detected_source_provider(detected: DetectedStorageSource, current_provider: &str) -> String {
    match detected {
        DetectedStorageSource::Plain => "plain".to_string(),
        DetectedStorageSource::Env => "env".to_string(),
        DetectedStorageSource::System => "system".to_string(),
        DetectedStorageSource::Mixed => "mixed".to_string(),
        DetectedStorageSource::Empty => current_provider.to_string(),
        DetectedStorageSource::Unknown => "unknown".to_string(),
    }
}

fn detected_source_matches_target(
    detected: DetectedStorageSource,
    source_provider: &str,
    target: &dyn CryptoProvider,
) -> bool {
    if !matches!(
        detected,
        DetectedStorageSource::Plain | DetectedStorageSource::Env | DetectedStorageSource::System
    ) {
        return false;
    }
    if source_provider != target.name() {
        return false;
    }
    match detected {
        DetectedStorageSource::System => matches!(target.name(), "system"),
        DetectedStorageSource::Env => target.name() == "env" && target.is_encrypted_configured(),
        DetectedStorageSource::Plain => target.name() == "plain",
        _ => false,
    }
}

fn detected_source_description(
    detected: DetectedStorageSource,
    source_system: &dyn CryptoProvider,
    legacy_env: Option<&dyn CryptoProvider>,
) -> String {
    match detected {
        DetectedStorageSource::Plain => PlaintextCryptoProvider.description(),
        DetectedStorageSource::Env => legacy_env
            .map(|provider| provider.description())
            .unwrap_or_else(|| {
                "env [AES-256-GCM: AGS_KEY not set or unavailable for preview]".to_string()
            }),
        DetectedStorageSource::System => source_system.description(),
        DetectedStorageSource::Mixed => {
            "mixed storage formats; all snapshots will be converted to the target".to_string()
        }
        DetectedStorageSource::Empty => "no credential snapshots present".to_string(),
        DetectedStorageSource::Unknown => "unrecognized credential frame".to_string(),
    }
}

/// 针对显式目标引擎的只读预览，允许注入 system 源 provider 以避免测试触碰真实钥匙串。
pub fn preview_cli_migration_with_sources(
    base_dir: &Path,
    target: &dyn CryptoProvider,
    source_system: &dyn CryptoProvider,
    legacy_env: Option<&dyn CryptoProvider>,
) -> Result<CliMigrationPreview> {
    validate_target_provider(target)?;
    let persisted_config = load_persisted_config(base_dir)?;
    let effective_config = load_global_config(base_dir)?;
    let effective_provider = effective_provider_name(&effective_config);
    let detected = detect_storage_source(base_dir)?;
    let source_provider = detected_source_provider(detected, &effective_provider);
    let source_description = detected_source_description(detected, source_system, legacy_env);
    let plan = preview_migration_with_sources(base_dir, target, source_system, legacy_env)?;
    let same_engine = if detected == DetectedStorageSource::Empty {
        effective_provider == target.name()
    } else {
        detected_source_matches_target(detected, &source_provider, target)
    };
    let persisted_provider = persisted_config
        .as_ref()
        .and_then(|config| config.crypto_provider.clone());
    let config_needs_update = !persisted_provider_matches_target(
        persisted_config.as_ref(),
        effective_provider.as_str(),
        target.name(),
    );

    Ok(CliMigrationPreview {
        plan,
        detected_source: detected,
        source_provider,
        source_description,
        effective_provider,
        persisted_provider,
        same_engine,
        config_needs_update,
    })
}

/// 只读迁移预览。不会调用系统凭据库的写入路径，也不会创建主密钥。
pub fn preview_migration_with_providers(
    base_dir: &Path,
    target: &dyn CryptoProvider,
    legacy_env: Option<&dyn CryptoProvider>,
) -> Result<MigrationPlan> {
    let system = SystemCryptoProvider::new();
    let source_system = if target.name() == "system" {
        target
    } else {
        &system as &dyn CryptoProvider
    };
    preview_migration_with_sources(base_dir, target, source_system, legacy_env)
}

/// 与 [`preview_migration_with_providers`] 相同，但允许注入 system 源 provider。
///
/// 生产入口从系统凭据库读取 system 快照；测试或嵌入调用可以注入独立实现。
pub fn preview_migration_with_sources(
    base_dir: &Path,
    target: &dyn CryptoProvider,
    source_system: &dyn CryptoProvider,
    legacy_env: Option<&dyn CryptoProvider>,
) -> Result<MigrationPlan> {
    let work = scan_migration(base_dir, source_system, legacy_env, target, false)?;
    Ok(work.summary)
}

/// 显式执行迁移。失败时回滚已经替换的本地快照。
pub fn apply_migration_with_providers(
    base_dir: &Path,
    target: &dyn CryptoProvider,
    legacy_env: Option<&dyn CryptoProvider>,
) -> Result<MigrationReport> {
    let system = SystemCryptoProvider::new();
    let source_system = if target.name() == "system" {
        target
    } else {
        &system as &dyn CryptoProvider
    };
    apply_migration_with_sources(base_dir, target, source_system, legacy_env)
}

/// 与 [`apply_migration_with_providers`] 相同，但允许注入 system 源 provider。
pub fn apply_migration_with_sources(
    base_dir: &Path,
    target: &dyn CryptoProvider,
    source_system: &dyn CryptoProvider,
    legacy_env: Option<&dyn CryptoProvider>,
) -> Result<MigrationReport> {
    apply_migration_inner(
        base_dir,
        target,
        source_system,
        legacy_env,
        "ags crypto migrate",
        || Ok(()),
    )
}

/// 与 [`apply_migration_with_sources`] 相同，但允许在快照写入并校验成功后执行
/// 提交回调。回调失败时回滚已替换的快照，用于保持凭据与配置一致。
pub fn apply_migration_with_sources_and_commit<F>(
    base_dir: &Path,
    target: &dyn CryptoProvider,
    source_system: &dyn CryptoProvider,
    legacy_env: Option<&dyn CryptoProvider>,
    preview_command: &str,
    commit: F,
) -> Result<MigrationReport>
where
    F: FnOnce() -> Result<()>,
{
    apply_migration_inner(
        base_dir,
        target,
        source_system,
        legacy_env,
        preview_command,
        commit,
    )
}

fn apply_migration_inner<F>(
    base_dir: &Path,
    target: &dyn CryptoProvider,
    source_system: &dyn CryptoProvider,
    legacy_env: Option<&dyn CryptoProvider>,
    preview_command: &str,
    commit: F,
) -> Result<MigrationReport>
where
    F: FnOnce() -> Result<()>,
{
    validate_target_provider(target)?;
    // 先做不触达系统钥匙串的确定性预检；若缺旧密钥、快照或目标不安全，
    // 必须在初始化系统主密钥之前中止。
    let work = scan_migration(base_dir, source_system, legacy_env, target, false)?;
    if work.summary.has_issues() {
        bail!(
            "Pre-migration validation failed; no data was written: {}. Run `{preview_command} --preview` to inspect the issues.",
            summarize_issues(&work.summary)
        );
    }
    // 系统/环境源快照的实际解密延后到确定性预检通过之后；目标自检与
    // 所有源快照解密都成功后才开始写入。
    let work = scan_migration(base_dir, source_system, legacy_env, target, true)?;
    if work.summary.has_issues() {
        bail!(
            "Pre-migration validation failed; no data was written: {}. Run `{preview_command} --preview` to inspect the issues.",
            summarize_issues(&work.summary)
        );
    }

    ensure_target_usable(target)?;

    // 已迁移快照也必须能在当前目标密钥下解密；否则可能来自另一台机器或损坏。
    for file in work
        .files
        .iter()
        .filter(|file| file.kind == SourceKind::AlreadySecure)
    {
        target.decrypt(&file.original).with_context(|| {
            format!(
                "Failed to verify existing secure {} snapshot (key mismatch or corrupted data)",
                file.agent
            )
        })?;
    }

    let mut changed: Vec<usize> = Vec::new();
    let mut migrated_accounts = 0;
    let mut migrated_orphans = 0;
    let mut migrated_backups = 0;

    for (idx, file) in work.files.iter().enumerate() {
        if file.kind == SourceKind::AlreadySecure {
            continue;
        }

        let plaintext = match file.plaintext.as_ref() {
            Some(value) => value,
            None => bail!("Internal error: snapshot to migrate is missing verified plaintext"),
        };

        let encrypted = match target.encrypt(plaintext) {
            Ok(value) => value,
            Err(error) => {
                return fail_with_rollback(
                    &work.files,
                    &changed,
                    error.context(format!("Failed to encrypt account ({})", file.agent)),
                );
            }
        };

        if let Err(error) = verify_target_frame(&encrypted, target) {
            return fail_with_rollback(&work.files, &changed, error);
        }
        match target.decrypt(&encrypted) {
            Ok(roundtrip) if roundtrip == *plaintext => {}
            Ok(_) => {
                return fail_with_rollback(
                    &work.files,
                    &changed,
                    anyhow::anyhow!("Target engine envelope self-check failed: decrypted data does not match original"),
                );
            }
            Err(error) => {
                return fail_with_rollback(
                    &work.files,
                    &changed,
                    error.context("Target engine envelope self-check failed"),
                );
            }
        }

        if let Err(error) = atomic_write(&file.path, &encrypted) {
            return fail_with_rollback(
                &work.files,
                &changed,
                error.context(format!(
                    "Failed to write migrated snapshot ({})",
                    file.agent
                )),
            );
        }
        changed.push(idx);
        if file.is_backup {
            migrated_backups += 1;
        } else if file.is_orphan {
            migrated_orphans += 1;
        } else {
            migrated_accounts += 1;
        }
    }

    // 从磁盘重新读取并校验，确保落盘内容不是仅存在于内存中的正确结果。
    for idx in &changed {
        let file = &work.files[*idx];
        let expected = match file.plaintext.as_ref() {
            Some(value) => value,
            None => bail!("Internal error: migration result is missing verification baseline"),
        };
        let on_disk = match fs::read(&file.path) {
            Ok(value) => value,
            Err(error) => {
                return fail_with_rollback(
                    &work.files,
                    &changed,
                    anyhow::Error::new(error).context(format!(
                        "Failed to re-read migrated snapshot ({})",
                        file.agent
                    )),
                );
            }
        };
        if let Err(error) = verify_target_frame(&on_disk, target) {
            return fail_with_rollback(&work.files, &changed, error);
        }
        match target.decrypt(&on_disk) {
            Ok(actual) if actual == *expected => {}
            Ok(_) => {
                return fail_with_rollback(
                    &work.files,
                    &changed,
                    anyhow::anyhow!("Post-migration verification failed: on-disk content does not match original"),
                );
            }
            Err(error) => {
                return fail_with_rollback(
                    &work.files,
                    &changed,
                    error.context("Failed to decrypt with target engine after migration"),
                );
            }
        }
    }

    if let Err(error) = commit() {
        return fail_with_rollback(
            &work.files,
            &changed,
            error.context("Failed to persist target configuration"),
        );
    }

    Ok(MigrationReport {
        plan: work.summary,
        applied: true,
        migrated_accounts,
        migrated_orphans,
        migrated_backups,
    })
}

fn validate_target_provider(target: &dyn CryptoProvider) -> Result<()> {
    match target.name() {
        "plain" | "system" | "env" => Ok(()),
        other => bail!(
            "Invalid target storage engine '{}': {}",
            other,
            target.description()
        ),
    }
}

fn ensure_target_usable(target: &dyn CryptoProvider) -> Result<()> {
    let probe = b"agent-switch migration probe";
    probe_provider_write(target, probe)
        .context("Cannot write with target storage engine: check system credential store, AGS_KEY, or plain configuration")
}

fn verify_target_frame(bytes: &[u8], target: &dyn CryptoProvider) -> Result<()> {
    verify_provider_frame(bytes, target)
}

fn target_provider_supports_writes(target: &dyn CryptoProvider) -> bool {
    match target.name() {
        "plain" | "system" => true,
        "env" => target.is_encrypted_configured(),
        _ => false,
    }
}

fn scan_migration(
    base_dir: &Path,
    source_system: &dyn CryptoProvider,
    legacy_env: Option<&dyn CryptoProvider>,
    target: &dyn CryptoProvider,
    for_apply: bool,
) -> Result<MigrationWork> {
    let target_secure = target_provider_supports_writes(target);
    let mut summary = MigrationPlan {
        target_provider: target.name().to_string(),
        target_description: target.description(),
        target_secure,
        agents: Vec::new(),
        total_accounts: 0,
        total_already_secure: 0,
        total_needs_migration: 0,
        total_blocked: 0,
        total_orphan_snapshots: 0,
        total_missing_snapshots: 0,
        total_plaintext_backups: 0,
        total_legacy_encrypted_backups: 0,
        issues: Vec::new(),
    };
    if target.name() == "env" && !target_secure {
        summary.issues.push(
            "env storage engine has no AGS_KEY set; cannot migrate to this target".to_string(),
        );
    }

    let mut files = Vec::new();

    for agent_id in SUPPORTED_AGENT_IDS {
        let store = Store::new(base_dir.join(agent_id));
        if !store.dir().exists() {
            continue;
        }

        let mut agent_plan = AgentMigrationPlan::new(*agent_id);
        let mut issues = BTreeSet::new();

        let registry = match store.load_registry() {
            Ok(registry) => registry,
            Err(_) => {
                issues.insert("registry.json is corrupted or cannot be parsed".to_string());
                crate::vault::Registry::default()
            }
        };
        agent_plan.accounts = registry.accounts.len();

        let mut expected_paths = BTreeSet::new();
        let mut account_entries: Vec<(Option<String>, PathBuf, bool)> = Vec::new();
        for account in &registry.accounts {
            let path = store.snapshot_path(&account.key);
            expected_paths.insert(path.clone());
            account_entries.push((Some(account.key.clone()), path.clone(), true));
            if !path.exists() {
                agent_plan.missing_snapshots += 1;
                issues.insert("Registry account is missing its snapshot file".to_string());
            }
        }

        let accounts_dir = store.accounts_dir();
        if accounts_dir.exists() {
            let mut entries = fs::read_dir(&accounts_dir)
                .with_context(|| {
                    format!(
                        "Failed to read credentials directory: {}",
                        accounts_dir.display()
                    )
                })?
                .collect::<std::io::Result<Vec<_>>>()?;
            entries.sort_by_key(|entry| entry.path());

            for entry in entries {
                let path = entry.path();
                if !entry.file_type()?.is_file() {
                    continue;
                }
                if expected_paths.contains(&path) {
                    continue;
                }
                agent_plan.orphan_snapshots += 1;
                account_entries.push((None, path, false));
            }
        }

        for (key, path, is_registry_account) in account_entries {
            if !path.exists() {
                continue;
            }
            let original = match fs::read(&path) {
                Ok(value) => value,
                Err(_) => {
                    agent_plan.blocked += 1;
                    issues.insert("Credential snapshot cannot be read".to_string());
                    continue;
                }
            };

            match classify_snapshot_for_migration(
                &original,
                source_system,
                legacy_env,
                target,
                for_apply,
            ) {
                SnapshotClassification::AlreadySecure => {
                    if is_registry_account {
                        agent_plan.already_secure += 1;
                    }
                    if for_apply {
                        files.push(FileWork {
                            agent: agent_id.to_string(),
                            path,
                            original,
                            kind: SourceKind::AlreadySecure,
                            plaintext: None,
                            is_backup: false,
                            is_orphan: key.is_none(),
                        });
                    }
                }
                SnapshotClassification::NeedsMigration { kind, plaintext } => {
                    if is_registry_account {
                        agent_plan.needs_migration += 1;
                        match kind {
                            SourceKind::Plaintext => agent_plan.plaintext += 1,
                            SourceKind::Unframed => agent_plan.unframed += 1,
                            SourceKind::LegacyEncrypted | SourceKind::SystemEncrypted => {
                                agent_plan.legacy_encrypted += 1;
                            }
                            SourceKind::AlreadySecure => {}
                        }
                    }
                    if for_apply {
                        let plaintext = match plaintext {
                            Some(value) => value,
                            None => {
                                agent_plan.blocked += 1;
                                issues.insert("Source snapshot decryption did not complete before migration; write aborted".to_string());
                                continue;
                            }
                        };
                        files.push(FileWork {
                            agent: agent_id.to_string(),
                            path,
                            original,
                            kind,
                            plaintext: Some(plaintext),
                            is_backup: false,
                            is_orphan: key.is_none(),
                        });
                    }
                }
                SnapshotClassification::Blocked(reason) => {
                    agent_plan.blocked += 1;
                    issues.insert(reason);
                }
            }
        }

        let mut backup_files = Vec::new();
        collect_files_recursive(&store.backups_dir(), &mut backup_files)?;
        backup_files.sort();
        for path in backup_files {
            let original = match fs::read(&path) {
                Ok(value) => value,
                Err(_) => {
                    agent_plan.blocked += 1;
                    issues.insert("Backup file cannot be read".to_string());
                    continue;
                }
            };
            if original.starts_with(ARCHIVE_MAGIC) || original.starts_with(RECOVERY_MAGIC) {
                // 独立口令加密的便携归档/恢复包不依赖本机主密钥。
                continue;
            }
            match classify_snapshot_for_migration(
                &original,
                source_system,
                legacy_env,
                target,
                for_apply,
            ) {
                SnapshotClassification::AlreadySecure => {
                    if for_apply {
                        files.push(FileWork {
                            agent: agent_id.to_string(),
                            path,
                            original,
                            kind: SourceKind::AlreadySecure,
                            plaintext: None,
                            is_backup: true,
                            is_orphan: false,
                        });
                    }
                }
                SnapshotClassification::NeedsMigration { kind, plaintext } => {
                    match kind {
                        SourceKind::LegacyEncrypted | SourceKind::SystemEncrypted => {
                            agent_plan.legacy_encrypted_backups += 1;
                        }
                        SourceKind::Plaintext | SourceKind::Unframed => {
                            agent_plan.plaintext_backups += 1;
                        }
                        SourceKind::AlreadySecure => {}
                    }
                    if for_apply {
                        let plaintext = match plaintext {
                            Some(value) => value,
                            None => {
                                agent_plan.blocked += 1;
                                issues.insert("Source backup decryption did not complete before migration; write aborted".to_string());
                                continue;
                            }
                        };
                        files.push(FileWork {
                            agent: agent_id.to_string(),
                            path,
                            original,
                            kind,
                            plaintext: Some(plaintext),
                            is_backup: true,
                            is_orphan: false,
                        });
                    }
                }
                SnapshotClassification::Blocked(reason) => {
                    agent_plan.blocked += 1;
                    issues.insert(format!("Backup file cannot be migrated ({})", reason));
                }
            }
        }

        agent_plan.issues = issues.into_iter().collect();
        summary.total_accounts += agent_plan.accounts;
        summary.total_already_secure += agent_plan.already_secure;
        summary.total_needs_migration += agent_plan.needs_migration;
        summary.total_blocked += agent_plan.blocked;
        summary.total_orphan_snapshots += agent_plan.orphan_snapshots;
        summary.total_missing_snapshots += agent_plan.missing_snapshots;
        summary.total_plaintext_backups += agent_plan.plaintext_backups;
        summary.total_legacy_encrypted_backups += agent_plan.legacy_encrypted_backups;
        summary.agents.push(agent_plan);
    }

    Ok(MigrationWork { summary, files })
}

fn classify_snapshot_for_migration(
    ciphertext: &[u8],
    source_system: &dyn CryptoProvider,
    legacy_env: Option<&dyn CryptoProvider>,
    target: &dyn CryptoProvider,
    for_apply: bool,
) -> SnapshotClassification {
    match classify_snapshot(ciphertext) {
        SnapshotFrame::Plaintext if target.name() == "plain" => {
            SnapshotClassification::AlreadySecure
        }
        SnapshotFrame::Plaintext => SnapshotClassification::NeedsMigration {
            kind: SourceKind::Plaintext,
            plaintext: Some(ciphertext[MAGIC_PLAIN.len()..].to_vec()),
        },
        SnapshotFrame::Unframed => SnapshotClassification::NeedsMigration {
            kind: SourceKind::Unframed,
            plaintext: Some(ciphertext.to_vec()),
        },
        SnapshotFrame::AesV1 => {
            let scheme = snapshot_aes_scheme(ciphertext);
            match scheme {
                Some(1) => {
                    if target.name() == "system" {
                        if !for_apply {
                            return SnapshotClassification::AlreadySecure;
                        }
                        return match target.decrypt(ciphertext) {
                            Ok(_) => SnapshotClassification::AlreadySecure,
                            Err(error) => SnapshotClassification::Blocked(format!(
                                "system encrypted snapshot cannot be decrypted (system master key mismatch or corrupted data): {error}"
                            )),
                        };
                    }

                    if !for_apply {
                        return SnapshotClassification::NeedsMigration {
                            kind: SourceKind::SystemEncrypted,
                            plaintext: None,
                        };
                    }

                    match source_system.decrypt(ciphertext) {
                        Ok(plaintext) => SnapshotClassification::NeedsMigration {
                            kind: SourceKind::SystemEncrypted,
                            plaintext: Some(plaintext),
                        },
                        Err(error) => SnapshotClassification::Blocked(format!(
                            "system encrypted snapshot cannot be decrypted (system master key mismatch or corrupted data): {error}"
                        )),
                    }
                }
                Some(2) => {
                    if target.name() == "env" && target.decrypt(ciphertext).is_ok() {
                        return SnapshotClassification::AlreadySecure;
                    }
                    match legacy_env {
                        Some(legacy) => match legacy.decrypt(ciphertext) {
                            Ok(plaintext) => SnapshotClassification::NeedsMigration {
                                kind: SourceKind::LegacyEncrypted,
                                plaintext: Some(plaintext),
                            },
                            Err(error) => SnapshotClassification::Blocked(format!(
                                "env encrypted snapshot cannot be decrypted (AGS_KEY mismatch or corrupted ciphertext): {error}"
                            )),
                        },
                        None => SnapshotClassification::Blocked(
                            "env encrypted snapshot requires the original AGS_KEY (provide it via environment variable)".to_string(),
                        ),
                    }
                }
                _ => SnapshotClassification::Blocked(
                    "Unsupported AGSV1 encryption scheme or corrupted frame".to_string(),
                ),
            }
        }
    }
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let mut entries = fs::read_dir(dir)
        .with_context(|| format!("Failed to read backups directory: {}", dir.display()))?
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

fn fail_with_rollback(
    files: &[FileWork],
    changed: &[usize],
    error: anyhow::Error,
) -> Result<MigrationReport> {
    if changed.is_empty() {
        return Err(error.context("Migration failed; no credential snapshots were written"));
    }

    let mut rollback_errors = Vec::new();
    for idx in changed.iter().rev() {
        let file = &files[*idx];
        if let Err(rollback_error) = atomic_write(&file.path, &file.original) {
            rollback_errors.push(format!("{}: {}", file.agent, rollback_error));
        }
    }

    if rollback_errors.is_empty() {
        Err(error.context("Migration failed; written snapshots were rolled back"))
    } else {
        Err(error.context(format!(
            "Migration failed and rollback was incomplete ({}); restore immediately via `ags export` or backups",
            rollback_errors.join("; ")
        )))
    }
}

fn summarize_issues(plan: &MigrationPlan) -> String {
    let mut parts = plan.issues.clone();
    for agent in &plan.agents {
        for issue in &agent.issues {
            parts.push(format!("{}: {}", agent.agent, issue));
        }
    }
    parts.sort();
    parts.dedup();
    if parts.is_empty() {
        "Unresolved migration issues remain".to_string()
    } else {
        parts.join("；")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::env::EnvCryptoProvider;
    use crate::crypto::plain::PlaintextCryptoProvider;
    use crate::crypto::system::{KeyStore, MemoryKeyStore, SystemCryptoProvider};
    use crate::vault::Account;
    use chrono::Utc;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tempfile::tempdir;

    fn env(key: Option<&str>) -> EnvCryptoProvider {
        EnvCryptoProvider::with_explicit_key(key)
    }

    fn add_registry_account(store: &Store, key: &str, email: &str) {
        let mut registry = store.load_registry().unwrap_or_default();
        registry.upsert(Account {
            key: key.to_string(),
            alias: Some("synthetic".to_string()),
            email: email.to_string(),
            plan: None,
            mode: None,
            added_at: Utc::now(),
            updated_at: None,
        });
        store.save_registry(&registry).unwrap();
    }

    fn read_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn visit(dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            if !dir.exists() {
                return;
            }
            let mut entries = fs::read_dir(dir)
                .unwrap()
                .collect::<std::io::Result<Vec<_>>>()
                .unwrap();
            entries.sort_by_key(|entry| entry.path());
            for entry in entries {
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    visit(&path, out);
                } else if entry.file_type().unwrap().is_file() {
                    out.insert(path.clone(), fs::read(path).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        visit(root, &mut out);
        out
    }

    fn tree_contains(root: &Path, needle: &[u8]) -> bool {
        read_tree(root)
            .values()
            .any(|bytes| bytes.windows(needle.len()).any(|window| window == needle))
    }

    fn write_plain_account(store: &Store, key: &str, secret: &[u8], framed: bool) {
        if framed {
            let mut bytes = MAGIC_PLAIN.to_vec();
            bytes.extend_from_slice(secret);
            atomic_write(&store.snapshot_path(key), &bytes).unwrap();
        } else {
            atomic_write(&store.snapshot_path(key), secret).unwrap();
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

    struct FailOnNthEncryptProvider {
        inner: EnvCryptoProvider,
        calls: AtomicUsize,
        fail_at: usize,
    }

    impl FailOnNthEncryptProvider {
        fn new(fail_at: usize) -> Self {
            Self {
                inner: env(Some("synthetic-rollback-target-key")),
                calls: AtomicUsize::new(0),
                fail_at,
            }
        }
    }

    impl CryptoProvider for FailOnNthEncryptProvider {
        fn name(&self) -> &'static str {
            "env"
        }

        fn description(&self) -> String {
            self.inner.description()
        }

        fn is_encrypted_configured(&self) -> bool {
            self.inner.is_encrypted_configured()
        }

        fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call == self.fail_at {
                bail!("synthetic encryption failure");
            }
            self.inner.encrypt(plaintext)
        }

        fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
            self.inner.decrypt(ciphertext)
        }
    }

    struct CountingKeyStore {
        inner: MemoryKeyStore,
        calls: Arc<AtomicUsize>,
    }

    impl KeyStore for CountingKeyStore {
        fn load_or_create_key(&self) -> Result<[u8; 32]> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.load_or_create_key()
        }
    }

    #[test]
    fn preview_is_read_only_and_apply_migrates_legacy_frames_and_backups() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let store = Store::new(base_dir.join("codex"));
        let old = env(Some("synthetic-old-env-key"));
        let target = env(Some("synthetic-new-env-key"));

        let plain_secret = b"{\"token\":\"synthetic-plain-secret\"}";
        let unframed_secret = b"{\"token\":\"synthetic-unframed-secret\"}";
        let encrypted_secret = b"{\"token\":\"synthetic-legacy-env-secret\"}";

        write_plain_account(&store, "codex:plain", plain_secret, true);
        add_registry_account(&store, "codex:plain", "synthetic-plain@example.com");
        write_plain_account(&store, "codex:unframed", unframed_secret, false);
        add_registry_account(&store, "codex:unframed", "synthetic-unframed@example.com");
        store
            .write_account("codex:legacy-env", encrypted_secret, &old)
            .unwrap();
        add_registry_account(&store, "codex:legacy-env", "synthetic-env@example.com");

        let backup_secret = b"{\"token\":\"synthetic-backup-secret\"}";
        let mut framed_backup = MAGIC_PLAIN.to_vec();
        framed_backup.extend_from_slice(backup_secret);
        atomic_write(
            &store.backups_dir().join("legacy_plain.json"),
            &framed_backup,
        )
        .unwrap();
        let raw_backup = b"{\"token\":\"synthetic-raw-backup-secret\"}";
        atomic_write(&store.backups_dir().join("legacy_raw.json"), raw_backup).unwrap();

        let before = read_tree(base_dir);
        let plan = preview_migration_with_providers(base_dir, &target, Some(&old)).unwrap();
        assert_eq!(
            read_tree(base_dir),
            before,
            "preview must not write any files"
        );
        assert!(plan.target_secure);
        assert!(!plan.has_issues(), "issues: {:?}", plan.issues);
        assert_eq!(plan.total_accounts, 3);
        assert_eq!(plan.total_needs_migration, 3);
        assert_eq!(plan.total_already_secure, 0);
        assert_eq!(plan.total_plaintext_backups, 2);
        let agent = &plan.agents[0];
        assert_eq!(agent.plaintext, 1);
        assert_eq!(agent.unframed, 1);
        assert_eq!(agent.legacy_encrypted, 1);

        let report = apply_migration_with_providers(base_dir, &target, Some(&old)).unwrap();
        assert!(report.applied);
        assert_eq!(report.migrated_accounts, 3);
        assert_eq!(report.migrated_backups, 2);
        assert_eq!(report.migrated_orphans, 0);

        for (key, expected) in [
            ("codex:plain", plain_secret.as_slice()),
            ("codex:unframed", unframed_secret.as_slice()),
            ("codex:legacy-env", encrypted_secret.as_slice()),
        ] {
            let ciphertext = store.read_account_ciphertext(key).unwrap();
            assert_eq!(classify_snapshot(&ciphertext), SnapshotFrame::AesV1);
            assert_eq!(snapshot_aes_scheme(&ciphertext), Some(2));
            assert_eq!(store.read_account(key, &target).unwrap(), expected);
        }

        let framed_after = fs::read(store.backups_dir().join("legacy_plain.json")).unwrap();
        assert_eq!(classify_snapshot(&framed_after), SnapshotFrame::AesV1);
        assert_eq!(target.decrypt(&framed_after).unwrap(), backup_secret);
        let raw_after = fs::read(store.backups_dir().join("legacy_raw.json")).unwrap();
        assert_eq!(classify_snapshot(&raw_after), SnapshotFrame::AesV1);
        assert_eq!(target.decrypt(&raw_after).unwrap(), raw_backup);

        assert!(!tree_contains(base_dir, b"synthetic-plain-secret"));
        assert!(!tree_contains(base_dir, b"synthetic-unframed-secret"));
        assert!(!tree_contains(base_dir, b"synthetic-legacy-env-secret"));
        assert!(!tree_contains(base_dir, b"synthetic-backup-secret"));
        assert!(!tree_contains(base_dir, b"synthetic-raw-backup-secret"));

        let after = preview_migration_with_providers(base_dir, &target, Some(&old)).unwrap();
        assert_eq!(after.total_accounts, 3);
        assert_eq!(after.total_already_secure, 3);
        assert_eq!(after.total_needs_migration, 0);
        assert_eq!(after.total_plaintext_backups, 0);
        assert!(!after.has_issues());
    }

    #[test]
    fn preview_system_target_does_not_touch_keychain_and_apply_validates() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let store = Store::new(base_dir.join("codex"));
        let fixed_key = [9u8; 32];
        let writer =
            SystemCryptoProvider::with_store(Arc::new(MemoryKeyStore::with_key(fixed_key)));
        let secret = b"{\"token\":\"synthetic-system-secret\"}";
        let encrypted = writer.encrypt(secret).unwrap();
        store
            .write_account_ciphertext("codex:system", &encrypted)
            .unwrap();
        add_registry_account(&store, "codex:system", "synthetic-system@example.com");

        let calls = Arc::new(AtomicUsize::new(0));
        let target = SystemCryptoProvider::with_store(Arc::new(CountingKeyStore {
            inner: MemoryKeyStore::with_key(fixed_key),
            calls: calls.clone(),
        }));

        let plan = preview_migration_with_providers(base_dir, &target, None).unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "preview must not access system credential store"
        );
        assert_eq!(plan.total_already_secure, 1);
        assert!(!plan.has_issues());

        let report = apply_migration_with_providers(base_dir, &target, None).unwrap();
        assert!(report.applied);
        assert_eq!(report.migrated_accounts, 0);
        assert!(calls.load(Ordering::SeqCst) >= 1);
        let on_disk = store.read_account_ciphertext("codex:system").unwrap();
        assert_eq!(snapshot_aes_scheme(&on_disk), Some(1));
        assert_eq!(store.read_account("codex:system", &target).unwrap(), secret);
    }

    #[test]
    fn preview_system_target_keeps_legacy_env_pending_without_keychain_access() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let store = Store::new(base_dir.join("codex"));
        let old = env(Some("synthetic-old-env-key"));
        let secret = b"{\"token\":\"synthetic-legacy-preview-secret\"}";
        store.write_account("codex:legacy", secret, &old).unwrap();
        add_registry_account(&store, "codex:legacy", "synthetic-legacy@example.com");

        let calls = Arc::new(AtomicUsize::new(0));
        let target = SystemCryptoProvider::with_store(Arc::new(CountingKeyStore {
            inner: MemoryKeyStore::with_key([11u8; 32]),
            calls: calls.clone(),
        }));
        let before = read_tree(base_dir);
        let plan = preview_migration_with_providers(base_dir, &target, Some(&old)).unwrap();

        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "preview must not access system credential store"
        );
        assert_eq!(plan.total_needs_migration, 1);
        assert_eq!(plan.agents[0].legacy_encrypted, 1);
        assert!(!plan.has_issues());
        assert_eq!(read_tree(base_dir), before);
    }

    #[test]
    fn missing_legacy_key_blocks_before_system_key_initialization() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let store = Store::new(base_dir.join("codex"));
        let old = env(Some("synthetic-missing-old-key"));
        let secret = b"{\"token\":\"synthetic-blocked-env-secret\"}";
        store.write_account("codex:legacy", secret, &old).unwrap();
        add_registry_account(&store, "codex:legacy", "synthetic-blocked@example.com");
        let before = read_tree(base_dir);

        let calls = Arc::new(AtomicUsize::new(0));
        let target = SystemCryptoProvider::with_store(Arc::new(CountingKeyStore {
            inner: MemoryKeyStore::new(),
            calls: calls.clone(),
        }));
        let error = apply_migration_with_providers(base_dir, &target, None).unwrap_err();

        assert!(error
            .to_string()
            .contains("Pre-migration validation failed"));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "blocking must return before system key initialization"
        );
        assert_eq!(read_tree(base_dir), before);
    }

    #[test]
    fn legacy_env_without_key_blocks_without_writing() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let store = Store::new(base_dir.join("codex"));
        let old = env(Some("synthetic-missing-old-key"));
        let target = env(Some("synthetic-target-key"));
        let secret = b"{\"token\":\"synthetic-no-legacy-key-secret\"}";
        store.write_account("codex:env", secret, &old).unwrap();
        add_registry_account(&store, "codex:env", "synthetic-env@example.com");
        let before = read_tree(base_dir);

        let plan = preview_migration_with_providers(base_dir, &target, None).unwrap();
        assert_eq!(plan.total_blocked, 1);
        assert!(plan.has_issues());
        assert!(plan
            .agents
            .iter()
            .flat_map(|agent| agent.issues.iter())
            .any(|issue| issue.contains("AGS_KEY")));

        let error = apply_migration_with_providers(base_dir, &target, None).unwrap_err();
        assert!(error
            .to_string()
            .contains("Pre-migration validation failed"));
        assert_eq!(read_tree(base_dir), before);
    }

    #[test]
    fn plain_target_is_allowed_and_env_without_key_is_refused_before_any_write() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let store = Store::new(base_dir.join("codex"));
        let secret = b"{\"token\":\"synthetic-insecure-target-secret\"}";
        write_plain_account(&store, "codex:plain", secret, true);
        add_registry_account(&store, "codex:plain", "synthetic-plain@example.com");
        let before = read_tree(base_dir);

        let plain = PlaintextCryptoProvider;
        let plan = preview_migration_with_providers(base_dir, &plain, None).unwrap();
        assert!(plan.target_secure);
        assert!(!plan.has_issues());

        let report = apply_migration_with_providers(base_dir, &plain, None).unwrap();
        assert!(report.applied);
        assert_eq!(report.migrated_accounts, 0);
        assert_eq!(read_tree(base_dir), before);

        let env_without_key = env(None);
        let plan = preview_migration_with_providers(base_dir, &env_without_key, None).unwrap();
        assert!(!plan.target_secure);
        assert!(plan.has_issues());
        let error = apply_migration_with_providers(base_dir, &env_without_key, None).unwrap_err();
        assert!(error.to_string().contains("AGS_KEY"));
        assert_eq!(read_tree(base_dir), before);
    }

    #[test]
    fn unavailable_target_fails_before_reading_or_writing_vault() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let store = Store::new(base_dir.join("codex"));
        let secret = b"{\"token\":\"synthetic-unavailable-target-secret\"}";
        write_plain_account(&store, "codex:plain", secret, true);
        add_registry_account(&store, "codex:plain", "synthetic-plain@example.com");
        let before = read_tree(base_dir);

        let error = apply_migration_with_providers(base_dir, &FailingProvider, None).unwrap_err();
        assert!(error
            .to_string()
            .contains("Cannot write with target storage engine"));
        assert!(!error
            .to_string()
            .contains("synthetic-unavailable-target-secret"));
        assert_eq!(read_tree(base_dir), before);
    }

    #[test]
    fn existing_secure_backup_is_decrypted_after_apply_preflight() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let store = Store::new(base_dir.join("codex"));
        let target =
            SystemCryptoProvider::with_store(Arc::new(MemoryKeyStore::with_key([21u8; 32])));
        let wrong =
            SystemCryptoProvider::with_store(Arc::new(MemoryKeyStore::with_key([22u8; 32])));
        let secret = b"{\"token\":\"synthetic-secure-backup\"}";

        store.write_account("codex:ok", secret, &target).unwrap();
        add_registry_account(&store, "codex:ok", "synthetic-ok@example.com");
        let secure_backup = wrong.encrypt(secret).unwrap();
        atomic_write(&store.backups_dir().join("existing.agsc"), &secure_backup).unwrap();
        let before = read_tree(base_dir);

        let error = apply_migration_with_providers(base_dir, &target, None).unwrap_err();
        assert!(
            format!("{:#}", error).contains("system encrypted snapshot cannot be decrypted"),
            "error: {error:#}"
        );
        assert_eq!(read_tree(base_dir), before);
    }

    #[test]
    fn midway_encryption_failure_rolls_back_changed_snapshots() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let store = Store::new(base_dir.join("codex"));
        let first = b"{\"token\":\"synthetic-rollback-first\"}";
        let second = b"{\"token\":\"synthetic-rollback-second\"}";
        write_plain_account(&store, "codex:first", first, true);
        write_plain_account(&store, "codex:second", second, true);
        add_registry_account(&store, "codex:first", "synthetic-first@example.com");
        add_registry_account(&store, "codex:second", "synthetic-second@example.com");
        let before = read_tree(base_dir);

        // 第 1 次加密用于目标引擎自检，第 2 次写入第一个账号，第 3 次失败并触发回滚。
        let target = FailOnNthEncryptProvider::new(3);
        let error = apply_migration_with_providers(base_dir, &target, None).unwrap_err();
        assert!(error.to_string().contains("rolled back"));
        assert_eq!(
            read_tree(base_dir),
            before,
            "all original snapshots should be restored after failure"
        );
        assert!(!fs::read_dir(store.dir())
            .unwrap()
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().contains(".tmp.")));
    }

    #[test]
    fn missing_snapshot_blocks_all_writes() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let store = Store::new(base_dir.join("codex"));
        let target = env(Some("synthetic-missing-target-key"));
        let secret = b"{\"token\":\"synthetic-missing-plain\"}";
        write_plain_account(&store, "codex:present", secret, true);
        add_registry_account(&store, "codex:present", "synthetic-present@example.com");
        add_registry_account(&store, "codex:missing", "synthetic-missing@example.com");
        let before = read_tree(base_dir);

        let plan = preview_migration_with_providers(base_dir, &target, None).unwrap();
        assert_eq!(plan.total_missing_snapshots, 1);
        assert!(plan.has_issues());
        let error = apply_migration_with_providers(base_dir, &target, None).unwrap_err();
        assert!(error
            .to_string()
            .contains("Pre-migration validation failed"));
        assert_eq!(read_tree(base_dir), before);
    }

    #[test]
    fn interrupted_mixed_vault_can_resume_to_completion() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let store = Store::new(base_dir.join("codex"));
        let target = env(Some("synthetic-resume-target-key"));
        let first = b"{\"token\":\"synthetic-resume-first\"}";
        let second = b"{\"token\":\"synthetic-resume-second\"}";

        // 模拟上一次迁移在写入第一个账号后中断：一个已是目标帧，另一个仍是旧明文。
        store.write_account("codex:first", first, &target).unwrap();
        add_registry_account(&store, "codex:first", "synthetic-first@example.com");
        write_plain_account(&store, "codex:second", second, true);
        add_registry_account(&store, "codex:second", "synthetic-second@example.com");

        let plan = preview_migration_with_providers(base_dir, &target, None).unwrap();
        assert_eq!(plan.total_already_secure, 1);
        assert_eq!(plan.total_needs_migration, 1);
        assert!(!plan.has_issues());

        let report = apply_migration_with_providers(base_dir, &target, None).unwrap();
        assert_eq!(report.migrated_accounts, 1);
        assert_eq!(store.read_account("codex:first", &target).unwrap(), first);
        assert_eq!(store.read_account("codex:second", &target).unwrap(), second);
        assert!(!tree_contains(base_dir, b"synthetic-resume-second"));
    }

    #[test]
    fn system_snapshot_migrates_to_plain_and_plain_snapshot_migrates_back_to_system() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let store = Store::new(base_dir.join("codex"));
        let system =
            SystemCryptoProvider::with_store(Arc::new(MemoryKeyStore::with_key([31u8; 32])));
        let plain = PlaintextCryptoProvider;
        let secret = b"{\"token\":\"synthetic-system-plain-roundtrip\"}";

        store
            .write_account("codex:roundtrip", secret, &system)
            .unwrap();
        add_registry_account(&store, "codex:roundtrip", "synthetic-roundtrip@example.com");

        let plan = preview_migration_with_sources(base_dir, &plain, &system, None).unwrap();
        assert!(!plan.has_issues());
        assert_eq!(plan.total_needs_migration, 1);
        assert_eq!(plan.total_blocked, 0);

        let report = apply_migration_with_sources(base_dir, &plain, &system, None).unwrap();
        assert_eq!(report.migrated_accounts, 1);
        let plaintext = store.read_account_ciphertext("codex:roundtrip").unwrap();
        assert_eq!(classify_snapshot(&plaintext), SnapshotFrame::Plaintext);
        assert_eq!(plain.decrypt(&plaintext).unwrap(), secret);
        assert!(tree_contains(base_dir, secret));

        let plan = preview_migration_with_sources(base_dir, &system, &system, None).unwrap();
        assert!(!plan.has_issues());
        assert_eq!(plan.total_needs_migration, 1);

        let report = apply_migration_with_sources(base_dir, &system, &system, None).unwrap();
        assert_eq!(report.migrated_accounts, 1);
        let encrypted = store.read_account_ciphertext("codex:roundtrip").unwrap();
        assert_eq!(classify_snapshot(&encrypted), SnapshotFrame::AesV1);
        assert_eq!(snapshot_aes_scheme(&encrypted), Some(1));
        assert_eq!(
            store.read_account("codex:roundtrip", &system).unwrap(),
            secret
        );
        assert!(!tree_contains(base_dir, secret));
    }

    #[test]
    fn env_snapshot_migrates_to_system_without_touching_keychain_during_preview() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let store = Store::new(base_dir.join("codex"));
        let source = env(Some("synthetic-env-to-system-key"));
        let system =
            SystemCryptoProvider::with_store(Arc::new(MemoryKeyStore::with_key([41u8; 32])));
        let secret = b"{\"token\":\"synthetic-env-to-system-secret\"}";

        store.write_account("codex:env", secret, &source).unwrap();
        add_registry_account(&store, "codex:env", "synthetic-env-system@example.com");

        let plan =
            preview_migration_with_sources(base_dir, &system, &system, Some(&source)).unwrap();
        assert!(!plan.has_issues(), "issues: {:?}", plan.issues);
        assert_eq!(plan.total_needs_migration, 1);

        let report =
            apply_migration_with_sources(base_dir, &system, &system, Some(&source)).unwrap();
        assert_eq!(report.migrated_accounts, 1);
        let encrypted = store.read_account_ciphertext("codex:env").unwrap();
        assert_eq!(classify_snapshot(&encrypted), SnapshotFrame::AesV1);
        assert_eq!(snapshot_aes_scheme(&encrypted), Some(1));
        assert_eq!(store.read_account("codex:env", &system).unwrap(), secret);
        assert!(!tree_contains(base_dir, secret));
    }

    #[test]
    fn env_snapshot_migrates_to_plain() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let store = Store::new(base_dir.join("codex"));
        let source = env(Some("synthetic-env-to-plain-key"));
        let plain = PlaintextCryptoProvider;
        let secret = b"{\"token\":\"synthetic-env-to-plain-secret\"}";

        store.write_account("codex:env", secret, &source).unwrap();
        add_registry_account(&store, "codex:env", "synthetic-env@example.com");

        let plan = preview_migration_with_sources(base_dir, &plain, &plain, Some(&source)).unwrap();
        assert!(!plan.has_issues());
        assert_eq!(plan.total_needs_migration, 1);

        let report = apply_migration_with_sources(base_dir, &plain, &plain, Some(&source)).unwrap();
        assert_eq!(report.migrated_accounts, 1);
        let plaintext = store.read_account_ciphertext("codex:env").unwrap();
        assert_eq!(classify_snapshot(&plaintext), SnapshotFrame::Plaintext);
        assert_eq!(plain.decrypt(&plaintext).unwrap(), secret);
        assert!(tree_contains(base_dir, secret));
    }

    #[test]
    fn orphan_plaintext_snapshot_is_migrated() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let store = Store::new(base_dir.join("codex"));
        let target = env(Some("synthetic-orphan-target-key"));
        let secret = b"{\"token\":\"synthetic-orphan-secret\"}";
        let orphan_path = store
            .accounts_dir()
            .join("orphan_without_registry_entry.json");
        atomic_write(&orphan_path, secret).unwrap();

        let plan = preview_migration_with_providers(base_dir, &target, None).unwrap();
        assert_eq!(plan.total_orphan_snapshots, 1);
        assert!(!plan.has_issues());

        let report = apply_migration_with_providers(base_dir, &target, None).unwrap();
        assert_eq!(report.migrated_orphans, 1);
        let encrypted = fs::read(&orphan_path).unwrap();
        assert_eq!(classify_snapshot(&encrypted), SnapshotFrame::AesV1);
        assert_eq!(target.decrypt(&encrypted).unwrap(), secret);
        assert!(!tree_contains(base_dir, b"synthetic-orphan-secret"));
    }
}
