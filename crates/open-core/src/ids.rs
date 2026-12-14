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

macro_rules! define_prefixed_id {
    ($(#[$meta:meta])* $name:ident, $prefix:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            #[must_use]
            pub fn generate() -> Self {
                Self(format!("{}{}", $prefix, Uuid::new_v4().simple()))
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

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

define_prefixed_id!(
    /// Strongly-typed workspace identifier (tenant scope boundary).
    WorkspaceId,
    "ws_"
);
define_prefixed_id!(
    /// Strongly-typed project identifier (isolates API keys, conversations, policies, and usage).
    ProjectId,
    "proj_"
);
define_prefixed_id!(
    /// Strongly-typed user account identifier.
    UserId,
    "usr_"
);
define_prefixed_id!(
    /// Strongly-typed dashboard session identifier (never the raw cookie token).
    SessionId,
    "ses_"
);
define_prefixed_id!(
    /// Strongly-typed OPEN API key record identifier (never the secret).
    ApiKeyId,
    "key_"
);
define_prefixed_id!(
    /// Strongly-typed audit log entry identifier.
    AuditLogId,
    "aud_"
);
define_prefixed_id!(
    /// Strongly-typed provider connection record identifier.
    ProviderConnectionId,
    "pconn_"
);
define_prefixed_id!(
    /// Strongly-typed discovered provider model record identifier.
    ProviderModelId,
    "pmdl_"
);
define_prefixed_id!(
    /// Strongly-typed single-use OAuth state record identifier.
    OAuthStateId,
    "ost_"
);
define_prefixed_id!(
    /// Strongly-typed persisted gateway request record identifier.
    RequestRecordId,
    "req_"
);
define_prefixed_id!(
    /// Strongly-typed provider execution attempt identifier.
    RequestAttemptId,
    "att_"
);
define_prefixed_id!(
    /// Strongly-typed usage event record identifier.
    UsageEventId,
    "usg_"
);
define_prefixed_id!(
    /// Strongly-typed shared conversation identifier.
    ConversationId,
    "conv_"
);
define_prefixed_id!(
    /// Strongly-typed canonical conversation message identifier.
    MessageId,
    "msg_"
);
define_prefixed_id!(
    /// Strongly-typed routing policy identifier.
    RoutingPolicyId,
    "rpol_"
);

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
    fn prefixed_ids_have_expected_prefixes() {
        assert!(WorkspaceId::generate().as_str().starts_with("ws_"));
        assert!(ProjectId::generate().as_str().starts_with("proj_"));
        assert!(UserId::generate().as_str().starts_with("usr_"));
        assert!(SessionId::generate().as_str().starts_with("ses_"));
        assert!(ApiKeyId::generate().as_str().starts_with("key_"));
        assert!(AuditLogId::generate().as_str().starts_with("aud_"));
    }
}
