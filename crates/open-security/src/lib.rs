//! Cryptographic primitives, master key management, Argon2id password hashing,
//! OPEN API key / session / CSRF tokens, and secret redaction for OPEN.

pub mod crypto;
pub mod error;
pub mod password;
pub mod secret;
pub mod tokens;

pub use crypto::{
    EncryptedSecret, KeyRing, MasterKey, MasterKeySource, check_key_file_permissions,
    generate_master_key_file, write_key_ring_file,
};
pub use error::SecurityError;
pub use password::{MIN_PASSWORD_LEN, hash_password, validate_password_policy, verify_password};
pub use secret::{SecretString, is_sensitive_header, redact_token};
pub use tokens::{
    API_KEY_PREFIX, GeneratedApiKey, ParsedApiKey, generate_api_key, generate_csrf_token,
    generate_session_token, hash_token_sha256, parse_api_key, verify_token_sha256,
};
