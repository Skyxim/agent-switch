pub mod env;
pub mod plain;
pub mod system;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreEngine {
    Env,
    Plain,
    System,
}

impl StoreEngine {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "env" => Ok(StoreEngine::Env),
            "plain" | "none" => Ok(StoreEngine::Plain),
            "system" | "keyring" => Ok(StoreEngine::System),
            other => bail!(
                "Unknown store engine '{}'. Supported engines: env, plain (alias: none), system (alias: keyring)",
                other
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            StoreEngine::Env => "env",
            StoreEngine::Plain => "plain",
            StoreEngine::System => "system",
        }
    }
}

pub trait CryptoProvider: Send + Sync {
    /// Unique identifier for this provider (e.g., "env", "plain")
    fn name(&self) -> &'static str;

    /// Human-readable description including key status
    fn description(&self) -> String;

    /// 是否已配置为生成 AES-256-GCM 密文。该判断不访问系统凭据库，
    /// 仅用于迁移/导入预检；实际可用性由 encrypt/decrypt 自检确认。
    fn is_encrypted_configured(&self) -> bool;

    /// Encrypt plaintext bytes into ciphertext with framing
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>>;

    /// Decrypt framed ciphertext bytes back into plaintext
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>>;
}

struct UnsupportedCryptoProvider {
    reason: String,
}

impl CryptoProvider for UnsupportedCryptoProvider {
    fn name(&self) -> &'static str {
        "unavailable"
    }

    fn description(&self) -> String {
        format!("unavailable: {}", self.reason)
    }

    fn is_encrypted_configured(&self) -> bool {
        false
    }

    fn encrypt(&self, _plaintext: &[u8]) -> Result<Vec<u8>> {
        bail!("{}", self.reason)
    }

    fn decrypt(&self, _ciphertext: &[u8]) -> Result<Vec<u8>> {
        bail!("{}", self.reason)
    }
}

pub struct CryptoManager;

impl CryptoManager {
    /// Select provider by name, or use the secure system keyring default.
    pub fn get_provider(name: Option<&str>) -> Box<dyn CryptoProvider> {
        Self::create_provider(name, None)
    }

    /// Select provider by name with explicit key override (for migration or tests).
    ///
    /// An unset provider selects the OS credential store. If the system store is
    /// unavailable, that provider fails with an explicit error instead of falling
    /// back to an unencrypted or `AGS_KEY` store.
    pub fn create_provider(
        name: Option<&str>,
        explicit_key: Option<&str>,
    ) -> Box<dyn CryptoProvider> {
        let selected = name.unwrap_or("system");

        match StoreEngine::parse(selected) {
            Ok(StoreEngine::Plain) => Box::new(plain::PlaintextCryptoProvider),
            Ok(StoreEngine::System) => {
                // system 永远使用 OS 凭据库主密钥，不接受 env key 或静默回退。
                let _ = explicit_key;
                Box::new(system::SystemCryptoProvider::new())
            }
            Ok(StoreEngine::Env) => {
                if let Some(key) = explicit_key {
                    Box::new(env::EnvCryptoProvider::with_explicit_key(Some(key)))
                } else {
                    Box::new(env::EnvCryptoProvider::new())
                }
            }
            Err(reason) => Box::new(UnsupportedCryptoProvider {
                reason: reason.to_string(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crypto_manager_parameter_priority() {
        let plain = CryptoManager::get_provider(Some("plain"));
        assert_eq!(plain.name(), "plain");

        let env = CryptoManager::get_provider(Some("env"));
        assert_eq!(env.name(), "env");

        let default_prov = CryptoManager::get_provider(None);
        assert_eq!(default_prov.name(), "system");
    }

    #[test]
    fn test_crypto_manager_create_provider_with_explicit_key() {
        let provider = CryptoManager::create_provider(Some("env"), Some("test-key-123"));
        assert_eq!(provider.name(), "env");
        assert!(provider.description().contains("AES-256-GCM"));

        let system = CryptoManager::create_provider(Some("system"), Some("test-key-123"));
        assert_eq!(system.name(), "system");
    }

    #[test]
    fn test_invalid_provider_is_not_silently_downgraded() {
        let provider = CryptoManager::get_provider(Some("invalid-synthetic-engine"));
        assert_eq!(provider.name(), "unavailable");
        assert!(provider.description().contains("Unknown store engine"));
        assert!(provider.encrypt(b"synthetic").is_err());
        assert!(provider.decrypt(b"synthetic").is_err());
    }

    #[test]
    fn test_store_engine_parsing() {
        assert_eq!(StoreEngine::parse("env").unwrap(), StoreEngine::Env);
        assert_eq!(StoreEngine::parse("plain").unwrap(), StoreEngine::Plain);
        assert_eq!(StoreEngine::parse("none").unwrap(), StoreEngine::Plain);
        assert_eq!(StoreEngine::parse("system").unwrap(), StoreEngine::System);
        assert_eq!(StoreEngine::parse("keyring").unwrap(), StoreEngine::System);
        assert!(StoreEngine::parse("invalid").is_err());
    }
}
