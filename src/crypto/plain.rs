use super::CryptoProvider;
use anyhow::{bail, Result};

pub const MAGIC_PLAIN: &[u8] = b"AGSPLAIN";

pub struct PlaintextCryptoProvider;

impl CryptoProvider for PlaintextCryptoProvider {
    fn name(&self) -> &'static str {
        "plain"
    }

    fn description(&self) -> String {
        "Plaintext storage (explicit, unencrypted; magic: AGSPLAIN)".to_string()
    }

    fn is_encrypted_configured(&self) -> bool {
        false
    }

    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut framed = Vec::with_capacity(MAGIC_PLAIN.len() + plaintext.len());
        framed.extend_from_slice(MAGIC_PLAIN);
        framed.extend_from_slice(plaintext);
        Ok(framed)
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
    fn test_plain_encrypts_and_decrypts_framed_data() {
        let p = PlaintextCryptoProvider;
        let data = b"hello synthetic plaintext token";
        let framed = p.encrypt(data).unwrap();
        assert_eq!(p.decrypt(&framed).unwrap(), data);
        assert_eq!(p.decrypt(data).unwrap(), data);
    }
}
