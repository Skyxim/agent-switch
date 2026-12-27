pub mod migration;
pub mod registry;

use crate::crypto::env::MAGIC_V1;
use crate::crypto::plain::MAGIC_PLAIN;
use crate::crypto::CryptoProvider;
use crate::util::{atomic_write, ensure_private_dir};
use anyhow::{bail, Context, Result};
use chrono::Utc;
pub use registry::{Account, Registry, REGISTRY_VERSION};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

/// CredentialStore alias for Store, representing the encrypted snapshot storage engine.
pub type CredentialStore = Store;

/// 凭据快照的封装类型。该值仅用于本地格式识别，绝不包含明文内容。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotFrame {
    /// AES-256-GCM 帧 (`AGSV1`)。
    AesV1,
    /// 显式明文帧 (`AGSPLAIN`)。
    Plaintext,
    /// 无帧头旧数据，仅在明确迁移/只读兼容时使用。
    Unframed,
}

/// 识别凭据快照的封装格式，不尝试解密，也不返回任何凭据内容。
pub fn classify_snapshot(ciphertext: &[u8]) -> SnapshotFrame {
    if ciphertext.starts_with(MAGIC_V1) {
        SnapshotFrame::AesV1
    } else if ciphertext.starts_with(MAGIC_PLAIN) {
        SnapshotFrame::Plaintext
    } else {
        SnapshotFrame::Unframed
    }
}

/// 返回 `AGSV1` 帧的方案编号；旧 env 帧为 2，system 帧为 1。
pub fn snapshot_aes_scheme(ciphertext: &[u8]) -> Option<u8> {
    if ciphertext.starts_with(MAGIC_V1) {
        ciphertext.get(MAGIC_V1.len()).copied()
    } else {
        None
    }
}

/// 校验 provider 产出的帧确实对应当前显式选择的存储引擎。
///
/// 该检查只做帧格式判断，不读取凭据内容；调用方仍需做一次读写自检。
pub fn verify_provider_frame(ciphertext: &[u8], crypto: &dyn CryptoProvider) -> Result<()> {
    match crypto.name() {
        "plain" => {
            if classify_snapshot(ciphertext) != SnapshotFrame::Plaintext {
                bail!("plain storage engine did not produce an AGSPLAIN frame");
            }
        }
        "system" => {
            if classify_snapshot(ciphertext) != SnapshotFrame::AesV1
                || snapshot_aes_scheme(ciphertext) != Some(1)
            {
                bail!("system storage engine did not produce a supported AGSV1 encrypted frame");
            }
        }
        "env" => {
            if classify_snapshot(ciphertext) != SnapshotFrame::AesV1
                || snapshot_aes_scheme(ciphertext) != Some(2)
            {
                bail!("env storage engine did not produce a supported AGSV1 encrypted frame");
            }
        }
        other => bail!("Unknown target storage engine: {}", other),
    }
    Ok(())
}

/// 确认 provider 能写入目标帧、读取回来且内容一致。
pub fn probe_provider_write(crypto: &dyn CryptoProvider, plaintext: &[u8]) -> Result<()> {
    let framed = crypto.encrypt(plaintext)?;
    verify_provider_frame(&framed, crypto)?;
    let decrypted = crypto.decrypt(&framed)?;
    if decrypted != plaintext {
        bail!("Target storage engine self-check failed: decrypted data does not match");
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn registry_path(&self) -> PathBuf {
        self.dir.join("registry.json")
    }

    pub fn accounts_dir(&self) -> PathBuf {
        self.dir.join("accounts")
    }

    pub fn snapshot_path(&self, key: &str) -> PathBuf {
        let mut hasher = Sha256::new();
        hasher.update(key.as_bytes());
        let hash = hasher.finalize();
        let prefix = hex::encode(&hash[..12]);
        self.dir.join("accounts").join(format!("{}.json", prefix))
    }

    pub fn has_account(&self, key: &str) -> bool {
        self.snapshot_path(key).exists()
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.dir.join("backups")
    }

    pub fn load_registry(&self) -> Result<Registry> {
        let path = self.registry_path();
        if !path.exists() {
            return Ok(Registry::default());
        }
        let data = fs::read(&path)
            .with_context(|| format!("Failed to read registry: {}", path.display()))?;
        let reg: Registry = serde_json::from_slice(&data)
            .with_context(|| format!("Failed to parse registry: {}", path.display()))?;
        Ok(reg)
    }

    pub fn save_registry(&self, reg: &Registry) -> Result<()> {
        ensure_private_dir(&self.dir)?;
        let path = self.registry_path();
        let data = serde_json::to_vec_pretty(reg)?;
        atomic_write(&path, &data)
            .with_context(|| format!("Failed to save registry: {}", path.display()))?;
        Ok(())
    }

    /// 读取账号快照。
    ///
    /// AES 快照严格由当前 provider 解密，密钥不可用或密文损坏时直接报错。
    /// `AGSPLAIN` 与无帧头旧数据保留兼容读取，避免仅读取旧数据时触发系统
    /// 凭据库访问或创建主密钥；显式选择 plain 时写入仍由 plain provider 生成 `AGSPLAIN`。
    pub fn read_account(&self, key: &str, crypto: &dyn CryptoProvider) -> Result<Vec<u8>> {
        let path = self.snapshot_path(key);
        if !path.exists() {
            bail!("Account snapshot file not found: {}", path.display());
        }
        let ciphertext = fs::read(&path)
            .with_context(|| format!("Failed to read account snapshot: {}", path.display()))?;
        match classify_snapshot(&ciphertext) {
            SnapshotFrame::AesV1 => crypto
                .decrypt(&ciphertext)
                .with_context(|| format!("Failed to decrypt account {}", key)),
            // 兼容读取不调用当前 provider，避免仅读取旧数据时触发系统
            // 凭据库访问或创建主密钥。
            SnapshotFrame::Plaintext => Ok(ciphertext[MAGIC_PLAIN.len()..].to_vec()),
            SnapshotFrame::Unframed => Ok(ciphertext),
        }
    }

    /// 读取账号快照的原始封装字节，仅用于迁移、回滚和加密恢复包。
    pub fn read_account_ciphertext(&self, key: &str) -> Result<Vec<u8>> {
        let path = self.snapshot_path(key);
        if !path.exists() {
            bail!("Account snapshot file not found: {}", path.display());
        }
        fs::read(&path)
            .with_context(|| format!("Failed to read account snapshot: {}", path.display()))
    }

    /// 直接写入原始快照字节，仅用于恢复由调用方验证过的备份。
    pub fn write_account_ciphertext(&self, key: &str, ciphertext: &[u8]) -> Result<()> {
        ensure_private_dir(&self.accounts_dir())?;
        let path = self.snapshot_path(key);
        atomic_write(&path, ciphertext)
            .with_context(|| format!("Failed to write account snapshot: {}", path.display()))
    }

    pub fn write_account(&self, key: &str, data: &[u8], crypto: &dyn CryptoProvider) -> Result<()> {
        ensure_private_dir(&self.accounts_dir())?;
        let path = self.snapshot_path(key);
        let ciphertext = crypto
            .encrypt(data)
            .with_context(|| format!("Failed to encrypt account {}", key))?;
        atomic_write(&path, &ciphertext)
            .with_context(|| format!("Failed to write account snapshot: {}", path.display()))?;
        Ok(())
    }

    pub fn delete_account(&self, key: &str) -> Result<()> {
        let path = self.snapshot_path(key);
        if path.exists() {
            fs::remove_file(&path).with_context(|| {
                format!("Failed to delete account snapshot: {}", path.display())
            })?;
        }
        Ok(())
    }

    pub fn backup_file(&self, data: &[u8], label: &str) -> Result<PathBuf> {
        // 兼容入口只允许保存已有本地快照帧；真实 auth.json 等未封装明文
        // 必须改用带独立口令的便携归档，禁止以无帧头形式落盘到 backups/。
        if !matches!(
            classify_snapshot(data),
            SnapshotFrame::AesV1 | SnapshotFrame::Plaintext
        ) {
            bail!(
                "Refusing to write an unframed credential backup. Use `ags export` for portable encrypted backups."
            );
        }

        let bdir = self.backups_dir();
        ensure_private_dir(&bdir)?;
        let ts = Utc::now().format("%Y%m%d_%H%M%S");
        let safe_label: String = label
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let backup_path = bdir.join(format!("{}_{}.agsc", ts, safe_label));
        atomic_write(&backup_path, data)?;
        Ok(backup_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::env::EnvCryptoProvider;
    use tempfile::tempdir;

    #[test]
    fn test_store_snapshots() {
        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().to_path_buf());
        let crypto = EnvCryptoProvider::with_explicit_key(Some("synthetic-vault-test-key"));

        let key = "account:test";
        let content = b"{\"secret\":\"data\"}";

        assert!(!store.has_account(key));
        store.write_account(key, content, &crypto).unwrap();
        assert!(store.has_account(key));
        let loaded = store.read_account(key, &crypto).unwrap();
        assert_eq!(loaded, content);

        store.delete_account(key).unwrap();
        assert!(!store.has_account(key));
        assert!(store.read_account(key, &crypto).is_err());
    }

    #[test]
    fn test_legacy_plaintext_snapshot_is_read_only_compatible() {
        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().to_path_buf());
        let legacy_path = store.snapshot_path("codex:legacy");
        let payload = b"{\"tokens\":{\"access_token\":\"synthetic\"}}";
        let mut legacy = MAGIC_PLAIN.to_vec();
        legacy.extend_from_slice(payload);
        atomic_write(&legacy_path, &legacy).unwrap();

        assert_eq!(classify_snapshot(&legacy), SnapshotFrame::Plaintext);
        let current = EnvCryptoProvider::with_explicit_key(Some("synthetic-current-key"));
        assert_eq!(
            store.read_account("codex:legacy", &current).unwrap(),
            payload
        );
        assert_eq!(fs::read(&legacy_path).unwrap(), legacy);
    }

    #[test]
    fn test_aes_snapshot_does_not_downgrade_to_legacy_read() {
        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().to_path_buf());
        let old = EnvCryptoProvider::with_explicit_key(Some("old-synthetic-key"));
        store
            .write_account("codex:encrypted", b"synthetic-secret", &old)
            .unwrap();
        let wrong = EnvCryptoProvider::with_explicit_key(Some("wrong-synthetic-key"));
        let err = store.read_account("codex:encrypted", &wrong).unwrap_err();
        assert!(err.to_string().contains("Failed to decrypt account"));
    }

    #[test]
    fn test_legacy_reads_do_not_invoke_current_provider() {
        struct PanicProvider;
        impl CryptoProvider for PanicProvider {
            fn name(&self) -> &'static str {
                "panic"
            }

            fn description(&self) -> String {
                "panic".to_string()
            }

            fn is_encrypted_configured(&self) -> bool {
                false
            }

            fn encrypt(&self, _plaintext: &[u8]) -> Result<Vec<u8>> {
                panic!("legacy read must not encrypt")
            }

            fn decrypt(&self, _ciphertext: &[u8]) -> Result<Vec<u8>> {
                panic!("legacy read must not call current provider")
            }
        }

        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().to_path_buf());
        let payload = b"{\"synthetic\":\"legacy\"}";

        let framed_path = store.snapshot_path("codex:framed");
        let mut framed = MAGIC_PLAIN.to_vec();
        framed.extend_from_slice(payload);
        atomic_write(&framed_path, &framed).unwrap();

        let raw_path = store.snapshot_path("codex:raw");
        atomic_write(&raw_path, payload).unwrap();

        let provider = PanicProvider;
        assert_eq!(
            store.read_account("codex:framed", &provider).unwrap(),
            payload
        );
        assert_eq!(store.read_account("codex:raw", &provider).unwrap(), payload);
    }

    #[test]
    fn test_backup_file_refuses_unframed_and_keeps_framed_0600() {
        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().to_path_buf());

        let err = store
            .backup_file(b"{\"synthetic\":\"plaintext\"}", "current")
            .unwrap_err();
        assert!(err.to_string().contains("Refusing to write"));
        assert!(!store.backups_dir().exists());

        let crypto = EnvCryptoProvider::with_explicit_key(Some("synthetic-key"));
        let encrypted = crypto.encrypt(b"synthetic-secret").unwrap();
        let backup = store.backup_file(&encrypted, "current").unwrap();
        assert_eq!(fs::read(&backup).unwrap(), encrypted);

        let mut plaintext = MAGIC_PLAIN.to_vec();
        plaintext.extend_from_slice(b"synthetic-plain");
        let plain_backup = store.backup_file(&plaintext, "plain").unwrap();
        assert_eq!(fs::read(&plain_backup).unwrap(), plaintext);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
