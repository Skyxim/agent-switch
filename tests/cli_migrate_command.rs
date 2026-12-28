use agent_switch::commands::migrate::MigrateProviders;
use agent_switch::commands::{handle_migrate_with_providers, MigrateArgs};
use agent_switch::config::load_persisted_config;
use agent_switch::crypto::env::EnvCryptoProvider;
use agent_switch::crypto::plain::PlaintextCryptoProvider;
use agent_switch::crypto::system::{KeyStore, SystemCryptoProvider};
use agent_switch::crypto::CryptoProvider;
use agent_switch::util::atomic_write;
use agent_switch::vault::migration::detect_storage_source;
use agent_switch::vault::{classify_snapshot, snapshot_aes_scheme, Account, SnapshotFrame, Store};
use chrono::Utc;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::tempdir;

struct TestKeyStore([u8; 32]);

impl KeyStore for TestKeyStore {
    fn load_or_create_key(&self) -> anyhow::Result<[u8; 32]> {
        Ok(self.0)
    }
}

fn env_provider(key: &str) -> Arc<dyn CryptoProvider> {
    Arc::new(EnvCryptoProvider::with_explicit_key(Some(key)))
}

fn plain_provider() -> Arc<dyn CryptoProvider> {
    Arc::new(PlaintextCryptoProvider)
}

fn system_provider(key: [u8; 32]) -> Arc<dyn CryptoProvider> {
    Arc::new(SystemCryptoProvider::with_store(Arc::new(TestKeyStore(
        key,
    ))))
}

fn providers(
    target: Arc<dyn CryptoProvider>,
    source_system: Option<Arc<dyn CryptoProvider>>,
    legacy_env: Option<Arc<dyn CryptoProvider>>,
) -> MigrateProviders {
    MigrateProviders {
        source_system: source_system.unwrap_or_else(|| target.clone()),
        target,
        legacy_env,
    }
}

fn add_account(store: &Store, key: &str, email: &str) {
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

fn args(target: &str, preview: bool, yes: bool) -> MigrateArgs {
    MigrateArgs {
        target: target.to_string(),
        preview,
        yes,
    }
}

fn write_config(base_dir: &Path, provider: Option<&str>) {
    let body = match provider {
        Some(provider) => format!(r#"{{"crypto_provider":"{provider}"}}"#),
        None => "{}".to_string(),
    };
    fs::write(base_dir.join("config.json"), body).unwrap();
}

fn seed_plain_vault(base_dir: &Path, secret: &[u8]) {
    let store = Store::new(base_dir.join("codex"));
    let mut framed = b"AGSPLAIN".to_vec();
    framed.extend_from_slice(secret);
    atomic_write(&store.snapshot_path("codex:plain"), &framed).unwrap();
    add_account(&store, "codex:plain", "synthetic-plain@example.com");
}

fn seed_vault_with(base_dir: &Path, secret: &[u8], provider: &dyn CryptoProvider) {
    let store = Store::new(base_dir.join("codex"));
    store
        .write_account("codex:plain", secret, provider)
        .unwrap();
    add_account(&store, "codex:plain", "synthetic-plain@example.com");
}

#[test]
fn top_level_migrate_preview_is_read_only_and_does_not_touch_keychain() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let secret = b"{\"token\":\"synthetic-migrate-preview-secret\"}";
    seed_plain_vault(base_dir, secret);
    write_config(base_dir, Some("plain"));
    let before = read_tree(base_dir);

    handle_migrate_with_providers(
        base_dir,
        args("system", true, false),
        providers(system_provider([1u8; 32]), None, None),
    )
    .unwrap();

    assert_eq!(read_tree(base_dir), before);
    assert_eq!(
        load_persisted_config(base_dir)
            .unwrap()
            .unwrap()
            .crypto_provider
            .as_deref(),
        Some("plain")
    );
}

#[test]
fn non_interactive_without_yes_is_rejected_without_writing() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let secret = b"{\"token\":\"synthetic-non-interactive-secret\"}";
    seed_plain_vault(base_dir, secret);
    write_config(base_dir, Some("plain"));
    let before = read_tree(base_dir);

    let error = handle_migrate_with_providers(
        base_dir,
        args("env", false, false),
        providers(env_provider("synthetic-target-key"), None, None),
    )
    .unwrap_err();

    assert!(error.to_string().contains("--yes"));
    assert_eq!(read_tree(base_dir), before);
}

#[test]
fn plain_to_env_and_env_to_plain_update_config_after_verified_migration() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let secret = b"{\"token\":\"synthetic-plain-env-roundtrip\"}";
    seed_plain_vault(base_dir, secret);
    write_config(base_dir, Some("plain"));

    let env = env_provider("synthetic-roundtrip-key");
    handle_migrate_with_providers(
        base_dir,
        args("env", false, true),
        providers(env.clone(), None, None),
    )
    .unwrap();
    let store = Store::new(base_dir.join("codex"));
    let encrypted = store.read_account_ciphertext("codex:plain").unwrap();
    assert_eq!(classify_snapshot(&encrypted), SnapshotFrame::AesV1);
    assert_eq!(snapshot_aes_scheme(&encrypted), Some(2));
    assert_eq!(
        load_persisted_config(base_dir)
            .unwrap()
            .unwrap()
            .crypto_provider
            .as_deref(),
        Some("env")
    );
    assert_eq!(detect_storage_source(base_dir).unwrap().as_str(), "env");

    handle_migrate_with_providers(
        base_dir,
        args("plain", false, true),
        providers(
            plain_provider(),
            Some(system_provider([11u8; 32])),
            Some(env.clone()),
        ),
    )
    .unwrap();
    let plain = store.read_account_ciphertext("codex:plain").unwrap();
    assert_eq!(classify_snapshot(&plain), SnapshotFrame::Plaintext);
    assert_eq!(
        load_persisted_config(base_dir)
            .unwrap()
            .unwrap()
            .crypto_provider
            .as_deref(),
        Some("plain")
    );
    assert_eq!(detect_storage_source(base_dir).unwrap().as_str(), "plain");
}

#[test]
fn system_roundtrips_use_injected_provider_and_never_force_keychain() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let key = [7u8; 32];
    let secret = b"{\"token\":\"synthetic-system-roundtrip\"}";
    seed_plain_vault(base_dir, secret);
    write_config(base_dir, Some("plain"));

    let system = system_provider(key);
    handle_migrate_with_providers(
        base_dir,
        args("system", false, true),
        providers(system.clone(), None, None),
    )
    .unwrap();
    let store = Store::new(base_dir.join("codex"));
    let encrypted = store.read_account_ciphertext("codex:plain").unwrap();
    assert_eq!(classify_snapshot(&encrypted), SnapshotFrame::AesV1);
    assert_eq!(snapshot_aes_scheme(&encrypted), Some(1));
    assert_eq!(
        load_persisted_config(base_dir)
            .unwrap()
            .unwrap()
            .crypto_provider
            .as_deref(),
        Some("system")
    );

    handle_migrate_with_providers(
        base_dir,
        args("plain", false, true),
        providers(plain_provider(), Some(system.clone()), Some(system)),
    )
    .unwrap();
    assert_eq!(
        classify_snapshot(&store.read_account_ciphertext("codex:plain").unwrap()),
        SnapshotFrame::Plaintext
    );
}

#[test]
fn env_to_system_reverses_system_to_env() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let key = [8u8; 32];
    let secret = b"{\"token\":\"synthetic-env-system-roundtrip\"}";
    let system = system_provider(key);
    seed_vault_with(base_dir, secret, &*system);
    write_config(base_dir, Some("system"));

    let env = env_provider("synthetic-env-to-system-key");
    handle_migrate_with_providers(
        base_dir,
        args("env", false, true),
        providers(env.clone(), Some(system.clone()), None),
    )
    .unwrap();
    let store = Store::new(base_dir.join("codex"));
    let encrypted = store.read_account_ciphertext("codex:plain").unwrap();
    assert_eq!(snapshot_aes_scheme(&encrypted), Some(2));

    handle_migrate_with_providers(
        base_dir,
        args("system", false, true),
        providers(system, None, Some(env)),
    )
    .unwrap();
    let encrypted = store.read_account_ciphertext("codex:plain").unwrap();
    assert_eq!(snapshot_aes_scheme(&encrypted), Some(1));
}

#[test]
fn aliases_none_and_keyring_are_supported() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let secret = b"{\"token\":\"synthetic-alias-secret\"}";
    seed_plain_vault(base_dir, secret);
    write_config(base_dir, Some("plain"));

    handle_migrate_with_providers(
        base_dir,
        args("none", false, true),
        providers(plain_provider(), Some(system_provider([9u8; 32])), None),
    )
    .unwrap();
    assert_eq!(detect_storage_source(base_dir).unwrap().as_str(), "plain");

    handle_migrate_with_providers(
        base_dir,
        args("keyring", true, false),
        providers(system_provider([9u8; 32]), None, None),
    )
    .unwrap();
}

#[test]
fn env_without_ags_key_fails_before_writing() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let secret = b"{\"token\":\"synthetic-missing-env-key\"}";
    seed_plain_vault(base_dir, secret);
    write_config(base_dir, Some("plain"));
    let before = read_tree(base_dir);

    let error = handle_migrate_with_providers(
        base_dir,
        args("env", false, true),
        providers(
            Arc::new(EnvCryptoProvider::with_explicit_key(None)),
            None,
            None,
        ),
    )
    .unwrap_err();
    assert!(error.to_string().contains("AGS_KEY"));
    assert_eq!(read_tree(base_dir), before);
}

#[test]
fn invalid_target_is_rejected() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();

    let error = handle_migrate_with_providers(
        base_dir,
        args("invalid-synthetic-target", true, false),
        providers(env_provider("unused"), None, None),
    )
    .unwrap_err();
    assert!(error.to_string().contains("Unknown store engine"));
    assert!(!base_dir.join("config.json").exists());
}

#[test]
fn malformed_config_blocks_before_credential_writes() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let secret = b"{\"token\":\"synthetic-malformed-config\"}";
    seed_plain_vault(base_dir, secret);
    fs::write(base_dir.join("config.json"), b"{not valid json").unwrap();
    let before = read_tree(base_dir);

    let error = handle_migrate_with_providers(
        base_dir,
        args("env", false, true),
        providers(env_provider("synthetic-config-block-key"), None, None),
    )
    .unwrap_err();
    assert!(error.to_string().contains("Cannot update config.json"));
    assert_eq!(read_tree(base_dir), before);
}

#[test]
fn failed_config_update_prevents_migration_writes() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let secret = b"{\"token\":\"synthetic-config-rollback-secret\"}";
    seed_plain_vault(base_dir, secret);
    write_config(base_dir, Some("plain"));
    fs::remove_file(base_dir.join("config.json")).unwrap();
    fs::create_dir(base_dir.join("config.json")).unwrap();
    let before = read_tree(base_dir);

    let error = handle_migrate_with_providers(
        base_dir,
        args("env", false, true),
        providers(env_provider("synthetic-commit-fail-key"), None, None),
    )
    .unwrap_err();
    assert!(error.to_string().contains("Cannot update config.json"));
    assert_eq!(read_tree(base_dir), before);
}

#[test]
fn same_engine_is_lossless_without_rewriting_snapshots() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let secret = b"{\"token\":\"synthetic-same-engine-secret\"}";
    seed_plain_vault(base_dir, secret);
    write_config(base_dir, Some("plain"));
    let store = Store::new(base_dir.join("codex"));
    let before_snapshot = store.read_account_ciphertext("codex:plain").unwrap();
    let before = read_tree(base_dir);
    let config_before = before.get(&base_dir.join("config.json")).cloned();

    handle_migrate_with_providers(
        base_dir,
        args("plain", false, true),
        providers(plain_provider(), Some(env_provider("other-source")), None),
    )
    .unwrap();
    assert_eq!(read_tree(base_dir), before);
    assert_eq!(fs::read(base_dir.join("config.json")).ok(), config_before);
    assert_eq!(
        store.read_account_ciphertext("codex:plain").unwrap(),
        before_snapshot
    );
}

#[test]
fn invalid_encrypted_frame_is_blocked_before_any_write() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let store = Store::new(base_dir.join("codex"));
    atomic_write(
        &store.snapshot_path("codex:bad"),
        b"AGSV1\x99synthetic-invalid-frame",
    )
    .unwrap();
    add_account(&store, "codex:bad", "synthetic-bad@example.com");
    write_config(base_dir, Some("plain"));
    let before = read_tree(base_dir);

    let error = handle_migrate_with_providers(
        base_dir,
        args("env", false, true),
        providers(env_provider("synthetic-bad-frame-key"), None, None),
    )
    .unwrap_err();
    assert!(error
        .to_string()
        .contains("Pre-migration validation failed"));
    assert_eq!(read_tree(base_dir), before);
}

#[test]
fn migration_never_writes_or_echoes_synthetic_key_material() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let key = "synthetic-secret-target-key";
    let secret = b"{\"token\":\"synthetic-key-material-content\"}";
    seed_plain_vault(base_dir, secret);
    write_config(base_dir, Some("plain"));

    handle_migrate_with_providers(
        base_dir,
        args("env", false, true),
        providers(env_provider(key), None, None),
    )
    .unwrap();
    let config = fs::read_to_string(base_dir.join("config.json")).unwrap();
    assert!(!config.contains(key));
    assert!(!config.contains("synthetic-key-material-content"));
}

#[test]
fn env_target_without_key_is_reported_as_blocking_issue() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let secret = b"{\"token\":\"synthetic-env-blocked-secret\"}";
    seed_plain_vault(base_dir, secret);
    write_config(base_dir, Some("plain"));
    let before = read_tree(base_dir);

    handle_migrate_with_providers(
        base_dir,
        args("env", true, false),
        providers(
            Arc::new(EnvCryptoProvider::with_explicit_key(None)),
            None,
            None,
        ),
    )
    .unwrap();
    assert_eq!(read_tree(base_dir), before);

    let error = handle_migrate_with_providers(
        base_dir,
        args("env", false, true),
        providers(
            Arc::new(EnvCryptoProvider::with_explicit_key(None)),
            None,
            None,
        ),
    )
    .unwrap_err();
    assert!(error
        .to_string()
        .contains("Pre-migration validation failed"));
    assert!(error.to_string().contains("AGS_KEY"));
    assert_eq!(read_tree(base_dir), before);
}

#[test]
fn config_repair_keeps_same_engine_snapshots_byte_identical() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let secret = b"{\"token\":\"synthetic-config-repair-secret\"}";
    seed_plain_vault(base_dir, secret);
    write_config(base_dir, Some("env"));
    let store = Store::new(base_dir.join("codex"));
    let snapshot_before = store.read_account_ciphertext("codex:plain").unwrap();

    handle_migrate_with_providers(
        base_dir,
        args("plain", false, true),
        providers(plain_provider(), Some(env_provider("other-source")), None),
    )
    .unwrap();
    assert_eq!(
        store.read_account_ciphertext("codex:plain").unwrap(),
        snapshot_before
    );
    assert_eq!(
        load_persisted_config(base_dir)
            .unwrap()
            .unwrap()
            .crypto_provider
            .as_deref(),
        Some("plain")
    );
}

#[test]
fn preview_with_missing_target_config_reports_required_update_without_writing() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let secret = b"{\"token\":\"synthetic-preview-config-secret\"}";
    seed_plain_vault(base_dir, secret);
    let before = read_tree(base_dir);

    handle_migrate_with_providers(
        base_dir,
        args("plain", true, false),
        providers(plain_provider(), Some(env_provider("other")), None),
    )
    .unwrap();
    assert_eq!(read_tree(base_dir), before);
    assert!(!base_dir.join("config.json").exists());
}

#[test]
fn config_preserves_existing_fields_when_persisting_provider() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let secret = b"{\"token\":\"synthetic-config-fields-secret\"}";
    seed_plain_vault(base_dir, secret);
    fs::write(
        base_dir.join("config.json"),
        r#"{"crypto_provider":"plain","active_agents":{"codex":"codex:plain"}}"#,
    )
    .unwrap();

    handle_migrate_with_providers(
        base_dir,
        args("plain", false, true),
        providers(plain_provider(), Some(env_provider("unused")), None),
    )
    .unwrap();
    let config = load_persisted_config(base_dir).unwrap().unwrap();
    assert_eq!(config.crypto_provider.as_deref(), Some("plain"));
    assert_eq!(
        config.active_agents.get("codex").map(String::as_str),
        Some("codex:plain")
    );
}

#[test]
fn snapshot_commit_failure_rolls_back_credentials() {
    // 直接在事务层验证：快照提交回调失败时，已写入的快照应恢复为原始字节。
    use agent_switch::vault::migration::apply_migration_with_sources_and_commit;
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let secret = b"{\"token\":\"synthetic-commit-rollback-secret\"}";
    seed_plain_vault(base_dir, secret);
    let store = Store::new(base_dir.join("codex"));
    let before = read_tree(base_dir);
    let target = env_provider("synthetic-rollback-key");
    let error = apply_migration_with_sources_and_commit(
        base_dir,
        &*target,
        &*target,
        None,
        "ags migrate env",
        || Err(anyhow::anyhow!("synthetic config commit failure")),
    )
    .unwrap_err();
    assert!(error.to_string().contains("rolled back"));
    assert_eq!(read_tree(base_dir), before);
    assert_eq!(
        classify_snapshot(&store.read_account_ciphertext("codex:plain").unwrap()),
        SnapshotFrame::Plaintext
    );
}
