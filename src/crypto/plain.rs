use super::CryptoProvider;
use anyhow::{bail, Result};

pub const MAGIC_PLAIN: &[u8] = b"AGSPLAIN";

pub struct PlaintextCryptoProvider;

impl CryptoProvider for PlaintextCryptoProvider {
    fn name(&self) -> &'static str {
        "plain"
    }

    fn description(&self) -> String {
        "Legacy plaintext storage (read-only compatibility; magic: AGSPLAIN)".to_string()
    }

    fn is_encrypted_configured(&self) -> bool {
        false
    }

    fn encrypt(&self, _plaintext: &[u8]) -> Result<Vec<u8>> {
        bail!(
            "plain 旧存储引擎仅保留只读兼容，拒绝新写入；请使用 system 凭据库，或显式设置 AGS_CRYPTO_PROVIDER=env 与 AGS_KEY，并运行 `ags crypto migrate --preview` 迁移旧数据"
        )
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.starts_with(MAGIC_PLAIN) {
            Ok(ciphertext[MAGIC_PLAIN.len()..].to_vec())
        } else if ciphertext.starts_with(b"AGSV1") {
            bail!("Data was encrypted with AGSV1; cannot decrypt using plain provider");
        } else {
            // Unframed legacy/plain data fallback
            Ok(ciphertext.to_vec())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_plain_is_read_only_and_decrypts_legacy_frames() {
        let p = PlaintextCryptoProvider;
        let data = b"hello synthetic legacy token";
        let mut legacy = MAGIC_PLAIN.to_vec();
        legacy.extend_from_slice(data);
        assert_eq!(p.decrypt(&legacy).unwrap(), data);
        assert_eq!(p.decrypt(data).unwrap(), data);
        let error = p.encrypt(data).unwrap_err().to_string();
        assert!(error.contains("只读"));
        assert!(error.contains("拒绝新写入"));
    }
}
