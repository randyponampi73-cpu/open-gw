use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};

use crate::SecurityError;

/// Minimum admin/user password length (PRD Section 7.3: Argon2id, no default password).
pub const MIN_PASSWORD_LEN: usize = 12;

/// Validates password complexity requirements before hashing.
pub fn validate_password_policy(password: &str) -> Result<(), SecurityError> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(SecurityError::WeakPassword(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters long"
        )));
    }
    if password.trim().is_empty() {
        return Err(SecurityError::WeakPassword(
            "password cannot be blank or whitespace only".to_owned(),
        ));
    }
    Ok(())
}

/// Hashes a password with Argon2id (v19) and a fresh CSPRNG salt into a PHC string.
pub fn hash_password(password: &str) -> Result<String, SecurityError> {
    validate_password_policy(password)?;
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes())
        .map_err(|err| SecurityError::PasswordHash(err.to_string()))?;
    Ok(hash.to_string())
}

/// Verifies a plaintext password against a stored Argon2id PHC hash string.
#[must_use]
pub fn verify_password(password: &str, stored_phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_verifies_argon2id_password() {
        let hash = hash_password("correct-horse-battery-staple-42");
        assert!(hash.is_ok());
        let Ok(hash) = hash else {
            return;
        };

        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password("correct-horse-battery-staple-42", &hash));
        assert!(!verify_password("wrong-password-12345", &hash));
    }

    #[test]
    fn rejects_short_password() {
        let err = hash_password("short");
        assert!(matches!(err, Err(SecurityError::WeakPassword(_))));
    }
}
