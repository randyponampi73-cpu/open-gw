use std::path::PathBuf;

use thiserror::Error;

/// Structured security and cryptographic errors (never includes plaintext secrets).
#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("random number generation failed: {0}")]
    Random(String),

    #[error("invalid master key format: {0}")]
    InvalidMasterKey(String),

    #[error(
        "master key is required but not configured: set OPEN_MASTER_KEY or run `open-gw setup` to create a 0600 key file at '{expected_path}'"
    )]
    MasterKeyMissing { expected_path: PathBuf },

    #[error(
        "insecure permissions {:04o} on master key file '{path}': must be owner-only (0600); run `chmod 600 {}`",
        mode,
        path.display()
    )]
    InsecureKeyFilePermissions { path: PathBuf, mode: u32 },

    #[error("failed to read or write master key file '{path}': {source}")]
    KeyFileIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("unknown master key_id '{key_id}' required to decrypt stored secret")]
    UnknownKeyId { key_id: String },

    #[error("authenticated encryption failed")]
    EncryptionFailed,

    #[error("authenticated decryption failed (wrong key, tampered ciphertext, or mismatched AAD)")]
    DecryptionFailed,

    #[error("password does not meet security policy: {0}")]
    WeakPassword(String),

    #[error("password hashing failed: {0}")]
    PasswordHash(String),

    #[error("invalid API key format")]
    InvalidApiKeyFormat,
}
