use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// Wrapper for sensitive strings (passwords, API keys, tokens) that zeroizes memory on drop
/// and always redacts itself in `Debug` and `Display`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Exposes the underlying secret string explicitly at call sites that require it.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Returns `true` if the HTTP header name carries credentials or session material and must never be logged.
#[must_use]
pub fn is_sensitive_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-csrf-token"
            | "x-api-key"
    )
}

/// Redacts a raw secret token for safe diagnostics, preserving only non-secret prefix metadata when possible.
#[must_use]
pub fn redact_token(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("sk-open-")
        && let Some((lookup_id, _secret)) = rest.split_once('_')
        && !lookup_id.is_empty()
    {
        return format!("sk-open-{lookup_id}_[REDACTED]");
    }
    "[REDACTED]".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_redacts_debug_and_display() {
        let s = SecretString::new("super-secret-value");
        assert_eq!(format!("{s:?}"), "[REDACTED]");
        assert_eq!(format!("{s}"), "[REDACTED]");
        assert_eq!(s.expose_secret(), "super-secret-value");
    }

    #[test]
    fn redacts_open_api_key_and_arbitrary_tokens() {
        assert_eq!(
            redact_token("sk-open-abcd1234ef567890_secretpayload"),
            "sk-open-abcd1234ef567890_[REDACTED]"
        );
        assert_eq!(redact_token("Bearer rawtoken123"), "[REDACTED]");
    }

    #[test]
    fn detects_sensitive_headers_case_insensitively() {
        assert!(is_sensitive_header("Authorization"));
        assert!(is_sensitive_header("COOKIE"));
        assert!(is_sensitive_header("X-CSRF-Token"));
        assert!(!is_sensitive_header("X-Request-Id"));
    }
}
