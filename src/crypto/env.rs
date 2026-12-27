use super::plain::MAGIC_PLAIN;
use super::CryptoProvider;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Result};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::env;

pub const MAGIC_V1: &[u8] = b"AGSV1";
pub const ENV_VAR_NAME: &str = "AGS_KEY";
const SCHEME_ENV: u8 = 2;

pub struct EnvCryptoProvider {
    key: Option<[u8; 32]>,
}

impl EnvCryptoProvider {
    pub fn new() -> Self {
        let key = Self::resolve_key_from_env();
        Self { key }
    }

    pub fn with_explicit_key(raw: Option<&str>) -> Self {
        let key = raw.and_then(Self::parse_key_str);
        Self { key }
    }

    fn resolve_key_from_env() -> Option<[u8; 32]> {
        if let Ok(val) = env::var(ENV_VAR_NAME) {
            if let Some(key) = Self::parse_key_str(&val) {
                return Some(key);
            }
        }
        None
    }

    fn parse_key_str(raw: &str) -> Option<[u8; 32]> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.len() == 64 && hex::decode(trimmed).is_ok() {
            let bytes = hex::decode(trimmed).ok()?;
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes[..32]);
            Some(key)
        } else {
            let mut hasher = Sha256::new();
            hasher.update(trimmed.as_bytes());
            let result = hasher.finalize();
            let mut key = [0u8; 32];
            key.copy_from_slice(&result[..32]);
            Some(key)
        }
    }

    pub fn has_key(&self) -> bool {
        self.key.is_some()
    }
}

impl Default for EnvCryptoProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl CryptoProvider for EnvCryptoProvider {
    fn name(&self) -> &'static str {
        "env"
    }

    fn description(&self) -> String {
        if self.key.is_some() {
            format!("env [AES-256-GCM: {} is set]", ENV_VAR_NAME)
        } else {
            format!(
                "env [Unavailable: {} not set; new writes refused]",
                ENV_VAR_NAME
            )
        }
    }

    fn is_encrypted_configured(&self) -> bool {
        self.key.is_some()
    }

    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        match &self.key {
            Some(k) => {
                let cipher = Aes256Gcm::new_from_slice(k)
                    .map_err(|e| anyhow::anyhow!("Failed to initialize cipher: {}", e))?;

                let mut nonce_bytes = [0u8; 12];
                OsRng
                    .try_fill_bytes(&mut nonce_bytes)
                    .map_err(|e| anyhow::anyhow!("OS secure random source unavailable: {}", e))?;
                let nonce = Nonce::from_slice(&nonce_bytes);

                let ciphertext = cipher
                    .encrypt(
                        nonce,
                        Payload {
                            msg: plaintext,
                            aad: MAGIC_V1,
                        },
                    )
                    .map_err(|e| anyhow::anyhow!("Encryption failed: {}", e))?;

                let mut framed = Vec::with_capacity(MAGIC_V1.len() + 1 + 12 + ciphertext.len());
                framed.extend_from_slice(MAGIC_V1);
                framed.push(SCHEME_ENV);
                framed.extend_from_slice(&nonce_bytes);
                framed.extend_from_slice(&ciphertext);

                Ok(framed)
            }
            None => {
                // 禁止把缺少密钥的环境引擎静默降级为明文写入。旧 AGSPLAIN
                // 数据仍可由 decrypt 兼容读取；显式明文存储应选择 plain。
                bail!(
                    "env storage engine has no {} set; refusing new writes. Set {}, or explicitly set AGS_CRYPTO_PROVIDER=system",
                    ENV_VAR_NAME, ENV_VAR_NAME
                );
            }
        }
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        // 旧明文帧保留读取兼容；env 写入路径始终要求加密。
        if ciphertext.starts_with(MAGIC_PLAIN) {
            return Ok(ciphertext[MAGIC_PLAIN.len()..].to_vec());
        }

        if ciphertext.starts_with(MAGIC_V1) {
            if ciphertext.len() < 5 + 1 + 12 + 16 {
                bail!("Ciphertext too short (corrupted or truncated)");
            }
            let scheme = ciphertext[5];
            if scheme != SCHEME_ENV {
                bail!(
                    "AGSV1 frame scheme {} does not belong to the env storage engine; use the matching provider (system frame scheme is 1)",
                    scheme
                );
            }
            let key = match &self.key {
                Some(k) => k,
                None => {
                    bail!(
                        "Data is encrypted with AES-256-GCM (AGSV1), but {} is not set. Please set {} to decrypt.",
                        ENV_VAR_NAME,
                        ENV_VAR_NAME
                    );
                }
            };

            let nonce_bytes = &ciphertext[6..18];
            let encrypted_body = &ciphertext[18..];

            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|e| anyhow::anyhow!("Failed to initialize cipher: {}", e))?;
            let nonce = Nonce::from_slice(nonce_bytes);

            let decrypted = cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: encrypted_body,
                        aad: MAGIC_V1,
                    },
                )
                .map_err(|e| {
                    anyhow::anyhow!(
                        "Decryption failed ({} mismatch or corrupted data: {})",
                        ENV_VAR_NAME,
                        e
                    )
                })?;

            return Ok(decrypted);
        }

        // 无帧头旧数据仅保留读取兼容，迁移时会被重新加密。
        Ok(ciphertext.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_TEST_MUTEX: Mutex<()> = Mutex::new(());

    #[test]
    fn test_env_crypto_without_key_refuses_new_plaintext_writes() {
        let provider = EnvCryptoProvider::with_explicit_key(None);
        assert!(!provider.has_key());
        assert_eq!(
            provider.description(),
            "env [Unavailable: AGS_KEY not set; new writes refused]"
        );

        let plain = b"{\"user\":\"alice\"}";
        let error = provider.encrypt(plain).unwrap_err().to_string();
        assert!(error.contains("AGS_KEY"));
        assert!(error.contains("refusing new writes"));

        // 旧写入的 AGSPLAIN 与无帧头快照仍保持只读兼容。
        let mut framed = MAGIC_PLAIN.to_vec();
        framed.extend_from_slice(plain);
        assert_eq!(provider.decrypt(&framed).unwrap(), plain);
        assert_eq!(provider.decrypt(plain).unwrap(), plain);
    }

    #[test]
    fn test_env_crypto_with_key() {
        let provider = EnvCryptoProvider::with_explicit_key(Some("secret-passphrase"));
        assert!(provider.has_key());
        assert_eq!(provider.description(), "env [AES-256-GCM: AGS_KEY is set]");

        let plain = b"{\"user\":\"alice\"}";
        let enc = provider.encrypt(plain).unwrap();
        assert!(enc.starts_with(MAGIC_V1));

        let dec = provider.decrypt(&enc).unwrap();
        assert_eq!(dec, plain);

        // Attempting to decrypt with empty key should prompt that AGS_KEY is missing
        let no_key_provider = EnvCryptoProvider::with_explicit_key(None);
        let err = no_key_provider.decrypt(&enc).unwrap_err();
        assert!(err.to_string().contains("AGS_KEY is not set"));
    }

    #[test]
    fn test_env_crypto_env_var() {
        let _guard = ENV_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

        let prev_key = env::var(ENV_VAR_NAME).ok();

        // 1. None set -> unavailable for new writes, legacy reads remain allowed.
        env::remove_var(ENV_VAR_NAME);
        let p_none = EnvCryptoProvider::new();
        assert!(!p_none.has_key());

        // 2. AGS_KEY set -> has key
        env::set_var(ENV_VAR_NAME, "test-key-primary");
        let p_primary = EnvCryptoProvider::new();
        assert!(p_primary.has_key());
        let expected_key = EnvCryptoProvider::parse_key_str("test-key-primary");
        assert_eq!(p_primary.key, expected_key);

        // Restore
        match prev_key {
            Some(v) => env::set_var(ENV_VAR_NAME, v),
            None => env::remove_var(ENV_VAR_NAME),
        }
    }
}
