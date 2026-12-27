use agent_switch::crypto::env::EnvCryptoProvider;
use agent_switch::crypto::plain::MAGIC_PLAIN;
use agent_switch::crypto::CryptoProvider;
use agent_switch::util::atomic_write;
use agent_switch::vault::migration::{
    apply_migration_with_providers, preview_migration_with_providers,
};
use agent_switch::vault::{classify_snapshot, snapshot_aes_scheme, Account, SnapshotFrame, Store};
use anyhow::{bail, Result};
use chrono::Utc;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::tempdir;

fn env_provider(key: &str) -> EnvCryptoProvider {
    EnvCryptoProvider::with_explicit_key(Some(key))
}

fn write_plain_account(store: &Store, key: &str, secret: &[u8]) {
    let mut framed = MAGIC_PLAIN.to_vec();
    framed.extend_from_slice(secret);
    store.write_account_ciphertext(key, &framed).unwrap();
}

fn add_account(store: &Store, key: &str, email: &str) {
    let mut registry = store.load_registry().unwrap();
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

struct FailingProvider {
    calls: Arc<AtomicUsize>,
}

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
        self.calls.fetch_add(1, Ordering::SeqCst);
        bail!("synthetic OS credential store unavailable")
    }

    fn decrypt(&self, _ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        bail!("synthetic OS credential store unavailable")
    }
}

#[test]
fn public_migration_preview_is_read_only_and_apply_migrates_legacy_frames() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let store = Store::new(base_dir.join("codex"));
    let old = env_provider("synthetic-old-env-key-public");
    let target = env_provider("synthetic-new-env-key-public");

    let plain_secret = b"{\"token\":\"synthetic-public-plain-secret\"}";
    let old_env_secret = b"{\"token\":\"synthetic-public-old-env-secret\"}";

    write_plain_account(&store, "codex:plain", plain_secret);
    add_account(&store, "codex:plain", "synthetic-plain@example.com");

    // 无帧头旧数据。
    let unframed_secret = b"{\"token\":\"synthetic-public-unframed-secret\"}";
    atomic_write(&store.snapshot_path("codex:unframed"), unframed_secret).unwrap();
    add_account(&store, "codex:unframed", "synthetic-unframed@example.com");

    // 旧 env AES-256-GCM 帧（AGSV1 scheme 2）。
    store
        .write_account("codex:old-env", old_env_secret, &old)
        .unwrap();
    add_account(&store, "codex:old-env", "synthetic-env@example.com");

    let before = read_tree(base_dir);
    let plan = preview_migration_with_providers(base_dir, &target, Some(&old)).unwrap();
    assert_eq!(
        read_tree(base_dir),
        before,
        "preview must not write any files"
    );
    assert!(plan.target_secure);
    assert!(!plan.has_issues());
    assert_eq!(plan.total_accounts, 3);
    assert_eq!(plan.total_needs_migration, 3);
    assert_eq!(plan.total_already_secure, 0);

    let report = apply_migration_with_providers(base_dir, &target, Some(&old)).unwrap();
    assert!(report.applied);
    assert_eq!(report.migrated_accounts, 3);

    for (key, expected) in [
        ("codex:plain", plain_secret.as_slice()),
        ("codex:unframed", unframed_secret.as_slice()),
        ("codex:old-env", old_env_secret.as_slice()),
    ] {
        let snapshot = store.read_account_ciphertext(key).unwrap();
        assert_eq!(classify_snapshot(&snapshot), SnapshotFrame::AesV1);
        assert_eq!(snapshot_aes_scheme(&snapshot), Some(2));
        assert_eq!(store.read_account(key, &target).unwrap(), expected);
    }

    assert!(!tree_contains(base_dir, b"synthetic-public-plain-secret"));
    assert!(!tree_contains(
        base_dir,
        b"synthetic-public-unframed-secret"
    ));
    assert!(!tree_contains(base_dir, b"synthetic-public-old-env-secret"));
}

#[test]
fn public_migration_blocks_legacy_aes_without_source_key_and_leaves_vault_unchanged() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let store = Store::new(base_dir.join("codex"));
    let old = env_provider("synthetic-old-env-key-blocked");
    let target = env_provider("synthetic-new-env-key-blocked");
    let secret = b"{\"token\":\"synthetic-blocked-secret\"}";
    store.write_account("codex:old", secret, &old).unwrap();
    add_account(&store, "codex:old", "synthetic-blocked@example.com");
    let before = read_tree(base_dir);

    let plan = preview_migration_with_providers(base_dir, &target, None).unwrap();
    assert_eq!(plan.total_blocked, 1);
    assert!(plan.has_issues());

    let error = apply_migration_with_providers(base_dir, &target, None).unwrap_err();
    assert!(error
        .to_string()
        .contains("Pre-migration validation failed"));
    assert!(!error.to_string().contains("synthetic-blocked-secret"));
    assert_eq!(read_tree(base_dir), before);
}

#[test]
fn public_migration_preview_does_not_touch_unavailable_target() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path();
    let store = Store::new(base_dir.join("codex"));
    let secret = b"{\"token\":\"synthetic-unavailable-preview-secret\"}";
    write_plain_account(&store, "codex:plain", secret);
    add_account(&store, "codex:plain", "synthetic-preview@example.com");
    let before = read_tree(base_dir);

    let calls = Arc::new(AtomicUsize::new(0));
    let target = FailingProvider {
        calls: calls.clone(),
    };
    let plan = preview_migration_with_providers(base_dir, &target, None).unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "preview must not call the target engine"
    );
    assert!(plan.target_secure);
    assert!(!plan.has_issues());
    assert_eq!(read_tree(base_dir), before);

    let error = apply_migration_with_providers(base_dir, &target, None).unwrap_err();
    assert!(
        calls.load(Ordering::SeqCst) >= 1,
        "apply phase must actually trigger target provider self-check"
    );
    assert!(
        error.to_string().contains("credential store") || error.to_string().contains("unavailable")
    );
    assert!(!error
        .to_string()
        .contains("synthetic-unavailable-preview-secret"));
    assert_eq!(read_tree(base_dir), before);
}
