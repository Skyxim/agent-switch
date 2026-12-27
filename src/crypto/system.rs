//! OS credential-store backed encryption provider.
//!
//! The credential payload is always encrypted with AES-256-GCM before it is
//! written to disk. The 256-bit key is generated from the OS secure random
//! source and stored in the platform credential store. On platforms without a
//! supported credential store, encryption returns an explicit error; callers
//! must explicitly select the `env` engine or `plain` engine instead.

use super::env::MAGIC_V1;
use super::plain::MAGIC_PLAIN;
use super::CryptoProvider;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Result};
use rand::RngCore;
use std::sync::Arc;

pub const SYSTEM_SERVICE: &str = "agent-switch";
pub const SYSTEM_ACCOUNT: &str = "master-key-v1";
const SYSTEM_SCHEME: u8 = 1;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const FRAME_PREFIX_LEN: usize = 5 + 1 + NONCE_LEN;

/// Minimal key-storage boundary. Keeping this small makes tests independent of
/// the real user's OS credential store.
pub trait KeyStore: Send + Sync {
    fn load_or_create_key(&self) -> Result<[u8; KEY_LEN]>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemStoreErrorKind {
    Unavailable,
    Denied,
    Corrupt,
}

#[derive(Debug)]
pub struct SystemStoreError {
    kind: SystemStoreErrorKind,
    message: String,
}

impl SystemStoreError {
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            kind: SystemStoreErrorKind::Unavailable,
            message: message.into(),
        }
    }

    pub fn denied(message: impl Into<String>) -> Self {
        Self {
            kind: SystemStoreErrorKind::Denied,
            message: message.into(),
        }
    }

    pub fn corrupt(message: impl Into<String>) -> Self {
        Self {
            kind: SystemStoreErrorKind::Corrupt,
            message: message.into(),
        }
    }

    pub fn kind(&self) -> SystemStoreErrorKind {
        self.kind
    }
}

impl std::fmt::Display for SystemStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            SystemStoreErrorKind::Unavailable => write!(
                f,
                "OS credential store unavailable ({}). Unlock/start the system credential store, or explicitly set AGS_CRYPTO_PROVIDER=env and provide AGS_KEY.",
                self.message
            ),
            SystemStoreErrorKind::Denied => write!(
                f,
                "Cannot access OS credential store (permission denied: {}). Grant access, or explicitly set AGS_CRYPTO_PROVIDER=env and provide AGS_KEY.",
                self.message
            ),
            SystemStoreErrorKind::Corrupt => write!(
                f,
                "Invalid agent-switch master key in OS credential store ({}). Restore the system credential store or reinitialize credential storage.",
                self.message
            ),
        }
    }
}

impl std::error::Error for SystemStoreError {}

/// Builds an error that keeps the distinction between unavailable, denied and
/// invalid credential-store data visible to callers and tests.
fn store_error(kind: SystemStoreErrorKind, message: impl Into<String>) -> anyhow::Error {
    anyhow!(SystemStoreError::new(kind, message))
}

impl SystemStoreError {
    fn new(kind: SystemStoreErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// Editable in-memory key store used only by synthetic tests.
#[cfg(test)]
#[derive(Clone)]
pub struct MemoryKeyStore {
    key: Arc<std::sync::Mutex<Option<[u8; KEY_LEN]>>>,
}

#[cfg(test)]
impl Default for MemoryKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl MemoryKeyStore {
    pub fn new() -> Self {
        Self {
            key: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    pub fn with_key(key: [u8; KEY_LEN]) -> Self {
        Self {
            key: Arc::new(std::sync::Mutex::new(Some(key))),
        }
    }

    pub fn set_key(&self, key: [u8; KEY_LEN]) {
        *self.key.lock().unwrap_or_else(|e| e.into_inner()) = Some(key);
    }

    pub fn clear(&self) {
        *self.key.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

#[cfg(test)]
impl KeyStore for MemoryKeyStore {
    fn load_or_create_key(&self) -> Result<[u8; KEY_LEN]> {
        let mut key = self.key.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = *key {
            return Ok(existing);
        }
        let mut generated = [0u8; KEY_LEN];
        rand::rngs::OsRng
            .try_fill_bytes(&mut generated)
            .map_err(|e| store_error(SystemStoreErrorKind::Unavailable, e.to_string()))?;
        *key = Some(generated);
        Ok(generated)
    }
}

/// AES-256-GCM provider backed by an injectable OS key store. The key is
/// loaded lazily so merely querying `ags info` does not prompt the user.
pub struct SystemCryptoProvider {
    store: Arc<dyn KeyStore>,
    cached_key: std::sync::OnceLock<[u8; KEY_LEN]>,
}

impl SystemCryptoProvider {
    pub fn new() -> Self {
        Self::with_store(Arc::new(platform::PlatformKeyStore))
    }

    pub fn with_store(store: Arc<dyn KeyStore>) -> Self {
        Self {
            store,
            cached_key: std::sync::OnceLock::new(),
        }
    }

    fn key(&self) -> Result<[u8; KEY_LEN]> {
        if let Some(key) = self.cached_key.get() {
            return Ok(*key);
        }
        let key = self
            .store
            .load_or_create_key()
            .map_err(|e| anyhow!("Failed to load system master key: {e}"))?;
        let _ = self.cached_key.set(key);
        Ok(key)
    }
}

impl Default for SystemCryptoProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl CryptoProvider for SystemCryptoProvider {
    fn name(&self) -> &'static str {
        "system"
    }

    fn description(&self) -> String {
        "system [AES-256-GCM: OS credential store master key]".to_string()
    }

    fn is_encrypted_configured(&self) -> bool {
        // system 的可用性只能在真正 use 时检查，不能为了预检访问钥匙串。
        true
    }

    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let key = self.key()?;
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|e| anyhow!("Failed to initialize cipher: {e}"))?;
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|e| anyhow!("OS secure random source unavailable: {e}"))?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: MAGIC_V1,
                },
            )
            .map_err(|e| anyhow!("Encryption failed: {e}"))?;
        let mut out = Vec::with_capacity(FRAME_PREFIX_LEN + ciphertext.len());
        out.extend_from_slice(MAGIC_V1);
        out.push(SYSTEM_SCHEME);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.starts_with(MAGIC_PLAIN) {
            bail!("system storage engine does not decrypt legacy plaintext snapshots; run credential migration first");
        }
        if !ciphertext.starts_with(MAGIC_V1) {
            // Unframed legacy bytes are not silently interpreted as plaintext by a
            // secure provider; migration is required before using system storage.
            bail!("Unrecognized credential frame; run credential migration to convert legacy formats to the current engine");
        }
        if ciphertext.len() < FRAME_PREFIX_LEN + TAG_LEN {
            bail!("Ciphertext too short (corrupted or truncated)");
        }
        let scheme = ciphertext[5];
        if scheme != SYSTEM_SCHEME {
            bail!("Unsupported AGSV1 system credential frame scheme: {scheme}");
        }
        let key = self.key()?;
        let nonce = &ciphertext[6..18];
        let body = &ciphertext[18..];
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|e| anyhow!("Failed to initialize cipher: {e}"))?;
        let decrypted = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: body,
                    aad: MAGIC_V1,
                },
            )
            .map_err(|e| {
                anyhow!("System credential decryption failed (key mismatch or corrupted data): {e}")
            })?;
        Ok(decrypted)
    }
}

/// Parsed traversal layout for the provider's encrypted frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameInfo {
    pub magic: &'static [u8],
    pub scheme: u8,
}

pub fn inspect_frame(ciphertext: &[u8]) -> Option<FrameInfo> {
    if ciphertext.starts_with(MAGIC_V1) {
        return Some(FrameInfo {
            magic: MAGIC_V1,
            scheme: ciphertext.get(5).copied().unwrap_or(0),
        });
    }
    if ciphertext.starts_with(MAGIC_PLAIN) {
        return Some(FrameInfo {
            magic: MAGIC_PLAIN,
            scheme: 0,
        });
    }
    None
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
mod platform {
    use super::*;

    pub struct PlatformKeyStore;

    /// 跨进程串行化主密钥的读取/创建，避免两个首次启动的进程各生成一把
    /// 主密钥并互相覆盖，导致先写入的密文永久无法解密。
    struct KeyCreationLock {
        file: std::fs::File,
    }

    impl Drop for KeyCreationLock {
        fn drop(&mut self) {
            let _ = self.file.unlock();
        }
    }

    fn acquire_key_creation_lock() -> Result<KeyCreationLock> {
        use std::fs::OpenOptions;

        static PROCESS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _process_guard = PROCESS_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let base = dirs::cache_dir()
            .or_else(|| {
                std::env::var_os("AGS_HOME")
                    .map(|home| std::path::PathBuf::from(home).join("crypto"))
            })
            .ok_or_else(|| {
                store_error(
                    SystemStoreErrorKind::Unavailable,
                    "Cannot determine user cache directory to serialize master key creation",
                )
            })?;
        let dir = base.join("agent-switch");
        std::fs::create_dir_all(&dir).map_err(|error| {
            store_error(
                SystemStoreErrorKind::Unavailable,
                format!(
                    "Failed to create master key lock directory {}: {error}",
                    dir.display()
                ),
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).map_err(
                |error| {
                    store_error(
                        SystemStoreErrorKind::Unavailable,
                        format!("Failed to set master key lock directory permissions: {error}"),
                    )
                },
            )?;
        }

        let path = dir.join("master-key.lock");
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = options.open(&path).map_err(|error| {
            store_error(
                SystemStoreErrorKind::Unavailable,
                format!("Failed to open master key lock {}: {error}", path.display()),
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(
                |error| {
                    store_error(
                        SystemStoreErrorKind::Unavailable,
                        format!("Failed to set master key lock permissions: {error}"),
                    )
                },
            )?;
        }
        file.lock().map_err(|error| {
            store_error(
                SystemStoreErrorKind::Unavailable,
                format!("Failed to acquire master key lock: {error}"),
            )
        })?;
        Ok(KeyCreationLock { file })
    }

    #[cfg(target_os = "macos")]
    impl KeyStore for PlatformKeyStore {
        fn load_or_create_key(&self) -> Result<[u8; KEY_LEN]> {
            use security_framework::passwords;
            let _lock = acquire_key_creation_lock()?;
            let account = platform_account();
            match passwords::get_generic_password(SYSTEM_SERVICE, &account) {
                Ok(bytes) => decode_stored_key(&bytes),
                Err(error) if error.code() == ERR_SEC_ITEM_NOT_FOUND => create_macos_key(&account),
                Err(error) => Err(map_macos_error(error)),
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn create_macos_key(account: &str) -> Result<[u8; KEY_LEN]> {
        let mut key = [0u8; KEY_LEN];
        rand::rngs::OsRng
            .try_fill_bytes(&mut key)
            .map_err(|e| store_error(SystemStoreErrorKind::Unavailable, e.to_string()))?;
        let options = security_framework::passwords::PasswordOptions::new_generic_password(
            SYSTEM_SERVICE,
            account,
        );
        let encoded = key.iter().map(|b| format!("{b:02x}")).collect::<String>();
        match security_framework::passwords::set_generic_password_options(
            encoded.as_bytes(),
            options,
        ) {
            Ok(()) => Ok(key),
            Err(error) => {
                // Another process may have created the item between read and write.
                if error.code() == ERR_SEC_DUPLICATE_ITEM {
                    return get_macos_key(account);
                }
                Err(map_macos_error(error))
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn get_macos_key(account: &str) -> Result<[u8; KEY_LEN]> {
        security_framework::passwords::get_generic_password(SYSTEM_SERVICE, account)
            .map_err(map_macos_error)
            .and_then(|bytes| decode_stored_key(&bytes))
    }

    #[cfg(target_os = "macos")]
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
    #[cfg(target_os = "macos")]
    const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;

    #[cfg(target_os = "macos")]
    fn map_macos_error(error: security_framework::base::Error) -> anyhow::Error {
        let code = error.code();
        let kind = if code == -25293 || code == -25299 {
            SystemStoreErrorKind::Denied
        } else {
            SystemStoreErrorKind::Unavailable
        };
        store_error(kind, format!("macOS Keychain error {code}: {error}"))
    }

    #[cfg(target_os = "macos")]
    fn platform_account() -> String {
        SYSTEM_ACCOUNT.to_string()
    }

    #[cfg(target_os = "linux")]
    impl KeyStore for PlatformKeyStore {
        fn load_or_create_key(&self) -> Result<[u8; KEY_LEN]> {
            let _lock = acquire_key_creation_lock()?;
            // `secret-tool` is the standard Secret Service client used by
            // desktop Linux. It talks to the user's session Secret Service and
            // never creates a plaintext fallback.
            let output = std::process::Command::new("secret-tool")
                .args([
                    "lookup",
                    "service",
                    SYSTEM_SERVICE,
                    "username",
                    SYSTEM_ACCOUNT,
                ])
                .output()
                .map_err(|e| {
                    store_error(
                        SystemStoreErrorKind::Unavailable,
                        format!("secret-tool unavailable: {e}"),
                    )
                })?;
            if output.status.success() {
                if output.stdout.is_empty() {
                    return create_linux_key();
                }
                return decode_stored_key(&output.stdout);
            }
            let status = output.status.code().unwrap_or(1);
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            if status == 1 && stderr.is_empty() {
                // secret-tool 在没有匹配项时通常以 1 退出且无 stderr。
                return create_linux_key();
            }
            let lower = stderr.to_ascii_lowercase();
            let kind = if lower.contains("denied")
                || lower.contains("not authorized")
                || lower.contains("permission")
            {
                SystemStoreErrorKind::Denied
            } else {
                SystemStoreErrorKind::Unavailable
            };
            let detail = if stderr.is_empty() {
                format!("status {status}")
            } else {
                format!("status {status}: {stderr}")
            };
            Err(store_error(
                kind,
                format!("secret-tool lookup failed ({detail})"),
            ))
        }
    }

    #[cfg(target_os = "linux")]
    fn create_linux_key() -> Result<[u8; KEY_LEN]> {
        let mut key = [0u8; KEY_LEN];
        rand::rngs::OsRng
            .try_fill_bytes(&mut key)
            .map_err(|e| store_error(SystemStoreErrorKind::Unavailable, e.to_string()))?;
        let mut child = std::process::Command::new("secret-tool")
            .args([
                "store",
                "--label=agent-switch master key",
                "service",
                SYSTEM_SERVICE,
                "username",
                SYSTEM_ACCOUNT,
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| {
                store_error(
                    SystemStoreErrorKind::Unavailable,
                    format!("secret-tool unavailable: {e}"),
                )
            })?;
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().ok_or_else(|| {
                store_error(
                    SystemStoreErrorKind::Unavailable,
                    "secret-tool stdin unavailable",
                )
            })?;
            let encoded = key.iter().map(|b| format!("{b:02x}")).collect::<String>();
            stdin
                .write_all(encoded.as_bytes())
                .map_err(|e| store_error(SystemStoreErrorKind::Unavailable, e.to_string()))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| store_error(SystemStoreErrorKind::Unavailable, e.to_string()))?;
        if !output.status.success() {
            let status = output.status.code().unwrap_or(1);
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let lower = stderr.to_ascii_lowercase();
            let kind = if lower.contains("denied")
                || lower.contains("not authorized")
                || lower.contains("permission")
            {
                SystemStoreErrorKind::Denied
            } else {
                SystemStoreErrorKind::Unavailable
            };
            let detail = if stderr.is_empty() {
                format!("status {status}")
            } else {
                format!("status {status}: {stderr}")
            };
            return Err(store_error(
                kind,
                format!("secret-tool store failed ({detail})"),
            ));
        }
        Ok(key)
    }

    #[cfg(target_os = "windows")]
    impl KeyStore for PlatformKeyStore {
        fn load_or_create_key(&self) -> Result<[u8; KEY_LEN]> {
            let _lock = acquire_key_creation_lock()?;
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Foundation::{
                GetLastError, ERROR_NOT_FOUND, ERROR_NO_SUCH_LOGON_SESSION,
            };
            use windows_sys::Win32::Security::Credentials::{
                CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_ENTERPRISE,
                CRED_TYPE_GENERIC,
            };
            let target = to_wide(&format!("{SYSTEM_SERVICE}.{SYSTEM_ACCOUNT}"));
            let mut raw = std::ptr::null_mut();
            let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut raw) };
            if ok != 0 {
                let cred = unsafe { &*raw };
                let mut key = [0u8; KEY_LEN];
                if cred.CredentialBlobSize as usize != KEY_LEN {
                    unsafe { CredFree(raw.cast()) };
                    return Err(store_error(
                        SystemStoreErrorKind::Corrupt,
                        "Invalid Windows Credential Manager master key length",
                    ));
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(cred.CredentialBlob, key.as_mut_ptr(), KEY_LEN);
                    CredFree(raw.cast());
                }
                return Ok(key);
            }
            let last = unsafe { GetLastError() };
            if last == ERROR_NO_SUCH_LOGON_SESSION {
                return Err(store_error(
                    SystemStoreErrorKind::Unavailable,
                    format!("CredReadW failed (Win32 {last})"),
                ));
            }
            if last != ERROR_NOT_FOUND {
                return Err(store_error(
                    SystemStoreErrorKind::Denied,
                    format!("CredReadW failed (Win32 {last})"),
                ));
            }
            let mut key = [0u8; KEY_LEN];
            rand::rngs::OsRng
                .try_fill_bytes(&mut key)
                .map_err(|e| store_error(SystemStoreErrorKind::Unavailable, e.to_string()))?;
            let mut user = to_wide(&std::env::var("USERNAME").unwrap_or_default());
            let mut comment = to_wide("agent-switch master key");
            let mut target_mut = target.clone();
            let mut key_bytes = key;
            let cred = CREDENTIALW {
                Flags: 0,
                Type: CRED_TYPE_GENERIC,
                TargetName: target_mut.as_mut_ptr(),
                Comment: comment.as_mut_ptr(),
                LastWritten: Default::default(),
                CredentialBlobSize: KEY_LEN as u32,
                CredentialBlob: key_bytes.as_mut_ptr(),
                Persist: CRED_PERSIST_ENTERPRISE,
                AttributeCount: 0,
                Attributes: std::ptr::null_mut(),
                TargetAlias: std::ptr::null_mut(),
                UserName: user.as_mut_ptr(),
            };
            let ok = unsafe { CredWriteW(&cred, 0) };
            if ok == 0 {
                let error = unsafe { GetLastError() };
                return Err(store_error(
                    SystemStoreErrorKind::Denied,
                    format!("CredWriteW failed (Win32 {error})"),
                ));
            }
            Ok(key)
        }
    }

    #[cfg(target_os = "windows")]
    fn to_wide(value: &str) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        std::ffi::OsStr::new(value)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn decode_stored_key(raw: &[u8]) -> Result<[u8; KEY_LEN]> {
        let start = raw
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .unwrap_or(raw.len());
        let end = raw
            .iter()
            .rposition(|b| !b.is_ascii_whitespace())
            .map_or(start, |idx| idx + 1);
        let trimmed = &raw[start..end];
        let mut key = [0u8; KEY_LEN];
        if trimmed.len() == 64 {
            if let Ok(decoded) = hex::decode(trimmed) {
                key.copy_from_slice(&decoded);
                return Ok(key);
            }
        }
        Err(store_error(
            SystemStoreErrorKind::Corrupt,
            "Master key in system credential store is not 256-bit hex data",
        ))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
mod platform {
    use super::*;

    pub struct PlatformKeyStore;

    impl KeyStore for PlatformKeyStore {
        fn load_or_create_key(&self) -> Result<[u8; KEY_LEN]> {
            Err(store_error(
                SystemStoreErrorKind::Unavailable,
                "System credential store is not supported on this platform",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct CountingStore {
        inner: MemoryKeyStore,
        creates: AtomicUsize,
    }

    impl KeyStore for CountingStore {
        fn load_or_create_key(&self) -> Result<[u8; KEY_LEN]> {
            self.creates.fetch_add(1, Ordering::SeqCst);
            self.inner.load_or_create_key()
        }
    }

    fn provider_with_key(key: [u8; KEY_LEN]) -> (SystemCryptoProvider, Arc<MemoryKeyStore>) {
        let store = Arc::new(MemoryKeyStore::with_key(key));
        (SystemCryptoProvider::with_store(store.clone()), store)
    }

    #[test]
    fn system_round_trip_and_non_deterministic_nonce() {
        let (provider, _) = provider_with_key([7u8; KEY_LEN]);
        let plaintext = b"{\"synthetic\":\"secret\"}";
        let first = provider.encrypt(plaintext).unwrap();
        let second = provider.encrypt(plaintext).unwrap();
        assert_ne!(first, second);
        assert!(first.starts_with(MAGIC_V1));
        assert_eq!(provider.decrypt(&first).unwrap(), plaintext);
        assert_eq!(provider.decrypt(&second).unwrap(), plaintext);
    }

    #[test]
    fn managed_key_is_256_bits_and_cached_per_provider() {
        let store = Arc::new(CountingStore::default());
        let provider = SystemCryptoProvider::with_store(store.clone());
        let _ = provider.encrypt(b"a").unwrap();
        let _ = provider.encrypt(b"b").unwrap();
        assert_eq!(store.creates.load(Ordering::SeqCst), 1);
        let key = store.inner.load_or_create_key().unwrap();
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn wrong_key_or_tamper_is_a_clear_error() {
        let (good, _) = provider_with_key([1u8; KEY_LEN]);
        let (bad, _) = provider_with_key([2u8; KEY_LEN]);
        let mut ciphertext = good.encrypt(b"synthetic payload").unwrap();
        assert!(bad.decrypt(&ciphertext).is_err());
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0xff;
        let error = good.decrypt(&ciphertext).unwrap_err().to_string();
        assert!(error.contains("decryption failed") || error.contains("corrupted data"));
    }

    #[test]
    fn plain_and_unframed_data_are_not_silently_accepted() {
        let (provider, _) = provider_with_key([3u8; KEY_LEN]);
        assert!(provider.decrypt(b"AGSPLAIN{\"x\":1}").is_err());
        assert!(provider.decrypt(b"{\"x\":1}").is_err());
    }

    #[test]
    fn key_store_unavailable_error_is_not_plaintext_fallback() {
        struct FailingStore;
        impl KeyStore for FailingStore {
            fn load_or_create_key(&self) -> Result<[u8; KEY_LEN]> {
                Err(store_error(
                    SystemStoreErrorKind::Unavailable,
                    "synthetic unavailable",
                ))
            }
        }
        let provider = SystemCryptoProvider::with_store(Arc::new(FailingStore));
        let error = provider.encrypt(b"secret").unwrap_err().to_string();
        assert!(error.contains("OS credential store unavailable"));
        assert!(provider.decrypt(b"AGSPLAINplain").is_err());
    }

    #[test]
    fn corrupted_frame_is_rejected() {
        let (provider, _) = provider_with_key([4u8; KEY_LEN]);
        let mut frame = provider.encrypt(b"payload").unwrap();
        frame[5] = 99;
        assert!(provider
            .decrypt(&frame)
            .unwrap_err()
            .to_string()
            .contains("scheme"));
        assert!(provider.decrypt(&frame[..10]).is_err());
    }
}
