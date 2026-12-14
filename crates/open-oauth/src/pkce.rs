use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use open_security::{SecretString, SecurityError, hash_token_sha256};
use sha2::{Digest, Sha256};

const VERIFIER_BYTES: usize = 32;
const STATE_BYTES: usize = 32;

/// RFC 7636 PKCE S256 verifier/challenge pair.
#[derive(Debug, Clone)]
pub struct PkcePair {
    pub verifier: SecretString,
    pub challenge: String,
    pub method: &'static str,
}

/// Generates a 32-byte CSPRNG PKCE `code_verifier` and its `S256` `code_challenge`.
pub fn generate_pkce_s256() -> Result<PkcePair, SecurityError> {
    let mut raw = [0u8; VERIFIER_BYTES];
    getrandom::fill(&mut raw).map_err(|err| SecurityError::Random(err.to_string()))?;
    let verifier_str = URL_SAFE_NO_PAD.encode(raw);
    let challenge = compute_s256_challenge(&verifier_str);
    Ok(PkcePair {
        verifier: SecretString::new(verifier_str),
        challenge,
        method: "S256",
    })
}

/// Computes `BASE64URL-NOPAD(SHA-256(verifier))` per RFC 7636.
#[must_use]
pub fn compute_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Generates a 32-byte CSPRNG OAuth `state` token and its `SHA-256` hex hash for DB storage.
pub fn generate_oauth_state() -> Result<(SecretString, String), SecurityError> {
    let mut raw = [0u8; STATE_BYTES];
    getrandom::fill(&mut raw).map_err(|err| SecurityError::Random(err.to_string()))?;
    let state = URL_SAFE_NO_PAD.encode(raw);
    let hash = hash_token_sha256(&state);
    Ok((SecretString::new(state), hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_rfc7636_s256_pkce_pair() {
        let pair = generate_pkce_s256();
        assert!(pair.is_ok());
        if let Ok(pair) = pair {
            assert_eq!(pair.method, "S256");
            assert_eq!(pair.verifier.expose_secret().len(), 43);
            assert_eq!(
                pair.challenge,
                compute_s256_challenge(pair.verifier.expose_secret())
            );
            assert_ne!(pair.challenge, pair.verifier.expose_secret());
        }
    }

    #[test]
    fn generates_unique_hashed_oauth_states() {
        let s1 = generate_oauth_state();
        let s2 = generate_oauth_state();
        assert!(s1.is_ok() && s2.is_ok());
        if let (Ok((t1, h1)), Ok((t2, h2))) = (s1, s2) {
            assert_ne!(t1.expose_secret(), t2.expose_secret());
            assert_ne!(h1, h2);
            assert_eq!(h1.len(), 64);
        }
    }
}
