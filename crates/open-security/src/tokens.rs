use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{SecretString, SecurityError};

/// Mandatory OPEN API key prefix (PRD Section 7.2: `sk-open-<lookup_id>_<secret>`).
pub const API_KEY_PREFIX: &str = "sk-open-";

const LOOKUP_ID_BYTES: usize = 8;
const SECRET_BYTES: usize = 32;

/// One-time output produced when creating an OPEN API key.
/// `plaintext_key` is shown ONCE and must never be persisted or logged.
#[derive(Debug)]
pub struct GeneratedApiKey {
    pub lookup_id: String,
    pub secret_hash: String,
    pub plaintext_key: SecretString,
}

/// Parsed components of a caller-supplied `sk-open-<lookup_id>_<secret>` token.
#[derive(Debug)]
pub struct ParsedApiKey {
    pub lookup_id: String,
    pub secret: SecretString,
}

/// Generates a new OPEN API key following PRD Section 7.2:
/// - `sk-open-<lookup_id>_<secret>`
/// - 32-byte CSPRNG secret
/// - stores indexed `lookup_id` + `SHA-256(secret)` hex digest.
pub fn generate_api_key() -> Result<GeneratedApiKey, SecurityError> {
    let mut lookup_raw = [0u8; LOOKUP_ID_BYTES];
    let mut secret_raw = [0u8; SECRET_BYTES];

    getrandom::fill(&mut lookup_raw).map_err(|err| SecurityError::Random(err.to_string()))?;
    getrandom::fill(&mut secret_raw).map_err(|err| SecurityError::Random(err.to_string()))?;

    let lookup_id = hex::encode(lookup_raw);
    let secret_encoded = URL_SAFE_NO_PAD.encode(secret_raw);
    let secret_hash = hash_token_sha256(&secret_encoded);
    let plaintext = format!("{API_KEY_PREFIX}{lookup_id}_{secret_encoded}");

    Ok(GeneratedApiKey {
        lookup_id,
        secret_hash,
        plaintext_key: SecretString::new(plaintext),
    })
}

/// Parses an OPEN API key string (`sk-open-<lookup_id>_<secret>`).
pub fn parse_api_key(raw: &str) -> Result<ParsedApiKey, SecurityError> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix(API_KEY_PREFIX)
        .ok_or(SecurityError::InvalidApiKeyFormat)?;

    let (lookup_id, secret) = rest
        .split_once('_')
        .ok_or(SecurityError::InvalidApiKeyFormat)?;

    if lookup_id.len() != LOOKUP_ID_BYTES * 2
        || !lookup_id.bytes().all(|b| b.is_ascii_hexdigit())
        || secret.len() < 32
    {
        return Err(SecurityError::InvalidApiKeyFormat);
    }

    Ok(ParsedApiKey {
        lookup_id: lookup_id.to_owned(),
        secret: SecretString::new(secret),
    })
}

/// Generates a 32-byte CSPRNG session token (URL-safe base64 without padding).
pub fn generate_session_token() -> Result<SecretString, SecurityError> {
    generate_random_token()
}

/// Generates a 32-byte CSPRNG CSRF token (URL-safe base64 without padding).
pub fn generate_csrf_token() -> Result<SecretString, SecurityError> {
    generate_random_token()
}

fn generate_random_token() -> Result<SecretString, SecurityError> {
    let mut raw = [0u8; SECRET_BYTES];
    getrandom::fill(&mut raw).map_err(|err| SecurityError::Random(err.to_string()))?;
    Ok(SecretString::new(URL_SAFE_NO_PAD.encode(raw)))
}

/// Computes `SHA-256(token)` as a 64-character lowercase hex digest.
#[must_use]
pub fn hash_token_sha256(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    hex::encode(digest)
}

/// Verifies a high-entropy token against its stored `SHA-256` hex digest using constant-time equality.
#[must_use]
pub fn verify_token_sha256(candidate: &str, expected_hex_digest: &str) -> bool {
    let Ok(expected_bytes) = hex::decode(expected_hex_digest) else {
        return false;
    };
    if expected_bytes.len() != 32 {
        return false;
    }
    let actual = Sha256::digest(candidate.as_bytes());
    bool::from(actual.as_slice().ct_eq(expected_bytes.as_slice()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_key_generation_parsing_and_constant_time_verification() {
        let generated = generate_api_key();
        assert!(generated.is_ok());
        let Ok(generated) = generated else {
            return;
        };

        let raw = generated.plaintext_key.expose_secret();
        assert!(raw.starts_with(API_KEY_PREFIX));

        let parsed = parse_api_key(raw);
        assert!(parsed.is_ok());
        let Ok(parsed) = parsed else {
            return;
        };

        assert_eq!(parsed.lookup_id, generated.lookup_id);
        assert!(verify_token_sha256(
            parsed.secret.expose_secret(),
            &generated.secret_hash
        ));
        assert!(!verify_token_sha256(
            "wrong-secret-value-00000000000000000000",
            &generated.secret_hash
        ));
    }

    #[test]
    fn rejects_malformed_api_keys() {
        assert!(parse_api_key("sk-other-1234567890abcdef_secret").is_err());
        assert!(parse_api_key("sk-open-short_secret").is_err());
        assert!(parse_api_key("sk-open-1234567890abcdef_short").is_err());
        assert!(parse_api_key("sk-open-missingunderscore").is_err());
    }

    #[test]
    fn session_and_csrf_tokens_hash_and_verify() {
        let tok = generate_session_token();
        assert!(tok.is_ok());
        if let Ok(tok) = tok {
            let hash = hash_token_sha256(tok.expose_secret());
            assert_eq!(hash.len(), 64);
            assert!(verify_token_sha256(tok.expose_secret(), &hash));
            assert!(!verify_token_sha256("forged", &hash));
        }

        let csrf = generate_csrf_token();
        assert!(csrf.is_ok());
        if let Ok(csrf) = csrf {
            let hash = hash_token_sha256(csrf.expose_secret());
            assert!(verify_token_sha256(csrf.expose_secret(), &hash));
        }
    }
}
