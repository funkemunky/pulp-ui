use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const NONCE_LEN: usize = 12;

/// Derive a 256-bit AES-GCM key from the configured session secret using SHA-256 domain separation.
pub fn derive_key(secret: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"pulp-ui:session-enc:v1:");
    hasher.update(secret.as_bytes());
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

pub fn encrypt_string(secret: &str, plaintext: &str) -> Result<String> {
    let key = derive_key(secret);
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| anyhow!("Failed to initialize AES-256-GCM cipher: {e}"))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|e| anyhow!("Encryption failed: {e}"))?;

    let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);
    Ok(URL_SAFE_NO_PAD.encode(combined))
}

pub fn decrypt_string(secret: &str, encoded: &str) -> Result<String> {
    let combined = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| anyhow!("Invalid encrypted payload encoding: {e}"))?;
    if combined.len() <= NONCE_LEN {
        return Err(anyhow!("Encrypted payload is too short"));
    }

    let key = derive_key(secret);
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| anyhow!("Failed to initialize AES-256-GCM cipher: {e}"))?;
    let nonce = Nonce::from_slice(&combined[..NONCE_LEN]);
    let plaintext = cipher
        .decrypt(nonce, &combined[NONCE_LEN..])
        .map_err(|_| anyhow!("Failed to decrypt session credential"))?;

    String::from_utf8(plaintext).map_err(|e| anyhow!("Decrypted payload is not UTF-8: {e}"))
}

pub fn random_token(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}
