use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

const MAX_REQUEST_ID_LEN: usize = 128;

/// Strongly-typed request identifier propagated in headers, logs, and error envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestId(String);

impl RequestId {
    /// Generates a new random UUID v4 request identifier.
    #[must_use]
    pub fn generate() -> Self {
        Self(Uuid::new_v4().to_string())
    }

    /// Accepts a caller-supplied request identifier only if it is bounded and safe
    /// for HTTP headers and structured logs; otherwise generates a fresh identifier.
    #[must_use]
    pub fn from_untrusted_or_generate(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some(candidate) if is_safe_request_id(candidate) => Self(candidate.to_owned()),
            _ => Self::generate(),
        }
    }

    /// Returns the underlying string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn is_safe_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_REQUEST_ID_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Strongly-typed workspace identifier (present from M1 so all schemas enforce tenant scope).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WorkspaceId(String);

impl WorkspaceId {
    #[must_use]
    pub fn generate() -> Self {
        Self(format!("ws_{}", Uuid::new_v4().simple()))
    }

    #[must_use]
    pub fn from_raw(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WorkspaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Strongly-typed project identifier (isolates API keys, conversations, policies, and usage).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProjectId(String);

impl ProjectId {
    #[must_use]
    pub fn generate() -> Self {
        Self(format!("proj_{}", Uuid::new_v4().simple()))
    }

    #[must_use]
    pub fn from_raw(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_request_id() {
        let id = RequestId::from_untrusted_or_generate(Some("req_abc-123.45"));
        assert_eq!(id.as_str(), "req_abc-123.45");
    }

    #[test]
    fn rejects_unsafe_or_empty_request_id() {
        let bad_newline = RequestId::from_untrusted_or_generate(Some("bad\nid"));
        assert_ne!(bad_newline.as_str(), "bad\nid");
        assert!(Uuid::parse_str(bad_newline.as_str()).is_ok());

        let empty = RequestId::from_untrusted_or_generate(Some("   "));
        assert!(Uuid::parse_str(empty.as_str()).is_ok());

        let too_long = "a".repeat(MAX_REQUEST_ID_LEN + 1);
        let generated = RequestId::from_untrusted_or_generate(Some(&too_long));
        assert!(Uuid::parse_str(generated.as_str()).is_ok());
    }

    #[test]
    fn workspace_and_project_ids_have_prefixes() {
        let ws = WorkspaceId::generate();
        let proj = ProjectId::generate();
        assert!(ws.as_str().starts_with("ws_"));
        assert!(proj.as_str().starts_with("proj_"));
    }
}
