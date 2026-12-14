//! Test-only deterministic mock provider adapter covering all 11 scenarios required by PRD Section 16:
//! Success, RateLimit, QuotaExhausted, AuthError, Timeout, Unavailable, InvalidResponse,
//! ContextLengthExceeded, SafetyRefusal, StreamSuccess, and StreamInterrupted.
//!
//! NEVER add this crate to production `[dependencies]`.

use std::sync::atomic::{AtomicUsize, Ordering};

use futures_util::stream;
use open_provider::{
    AuthMethod, BoxFuture, CanonicalCompletionRequest, CanonicalCompletionResponse,
    CanonicalMessage, CanonicalStreamChunk, CapabilitySupport, ConnectionCheckResult, ContentPart,
    FinishReason, IntegrationStatus, MessageMeta, MessageRole, ModelCapabilities, ModelDescriptor,
    OAuthProviderConfig, OAuthTokenResponse, ProviderAdapter, ProviderCredential, ProviderError,
    ProviderManifest, ProviderStream, RuntimeStatus, TokenUsage, UsageStatus,
    validate_model_capabilities,
};
use open_security::SecretString;

/// Deterministic behavior script for [`MockProvider`] (PRD Section 16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockScenario {
    Success,
    RateLimit,
    QuotaExhausted,
    AuthError,
    Timeout,
    Unavailable,
    InvalidResponse,
    ContextLengthExceeded,
    SafetyRefusal,
    StreamSuccess,
    StreamInterrupted,
}

/// Deterministic test-only implementation of [`ProviderAdapter`] supporting both BYO API key
/// and OAuth 2.0 + PKCE test flows.
#[derive(Debug)]
pub struct MockProvider {
    manifest: ProviderManifest,
    oauth: OAuthProviderConfig,
    scenario: MockScenario,
    call_count: AtomicUsize,
}

impl MockProvider {
    #[must_use]
    pub fn new(id: &str, scenario: MockScenario) -> Self {
        let models = vec![
            ModelDescriptor {
                provider_id: id.to_owned(),
                model_id: format!("{id}-text"),
                display_name: format!("{id} Text Model"),
                context_window: Some(8192),
                max_input_tokens: Some(6144),
                max_output_tokens: Some(2048),
                capabilities: ModelCapabilities {
                    streaming: CapabilitySupport::Supported,
                    vision: CapabilitySupport::Unsupported,
                    tools: CapabilitySupport::Supported,
                    structured_output: CapabilitySupport::Supported,
                    system_message: CapabilitySupport::Supported,
                    multimodal: CapabilitySupport::Unsupported,
                },
                available: true,
                last_verified_at: Some("2026-12-14T00:00:00Z".to_owned()),
            },
            ModelDescriptor {
                provider_id: id.to_owned(),
                model_id: format!("{id}-vision"),
                display_name: format!("{id} Vision Model"),
                context_window: Some(32768),
                max_input_tokens: Some(28672),
                max_output_tokens: Some(4096),
                capabilities: ModelCapabilities {
                    streaming: CapabilitySupport::Supported,
                    vision: CapabilitySupport::Supported,
                    tools: CapabilitySupport::Supported,
                    structured_output: CapabilitySupport::Supported,
                    system_message: CapabilitySupport::Supported,
                    multimodal: CapabilitySupport::Supported,
                },
                available: true,
                last_verified_at: Some("2026-12-14T00:00:00Z".to_owned()),
            },
        ];

        let manifest = ProviderManifest {
            id: id.to_owned(),
            name: format!("Mock Provider ({id})"),
            description: "Deterministic test-only provider adapter".to_owned(),
            auth_methods: vec![AuthMethod::ApiKey, AuthMethod::OAuth],
            integration_status: IntegrationStatus::Supported,
            runtime_status: RuntimeStatus::Active,
            docs_url: Some(format!("https://docs.example.com/mock/{id}")),
            verified_at: Some("2026-12-14T00:00:00Z".to_owned()),
            capabilities: ModelCapabilities {
                streaming: CapabilitySupport::Supported,
                vision: CapabilitySupport::Supported,
                tools: CapabilitySupport::Supported,
                structured_output: CapabilitySupport::Supported,
                system_message: CapabilitySupport::Supported,
                multimodal: CapabilitySupport::Supported,
            },
            supported_models: models,
        };

        let oauth = OAuthProviderConfig {
            authorization_url: format!("https://auth.example.com/{id}/authorize"),
            token_url: format!("https://auth.example.com/{id}/token"),
            revocation_url: Some(format!("https://auth.example.com/{id}/revoke")),
            client_id: format!("mock-client-{id}"),
            registered_redirect_uri: format!("http://127.0.0.1:8080/oauth/{id}/callback"),
            default_scopes: vec!["models.read".to_owned(), "inference.invoke".to_owned()],
            pkce_required: true,
            supports_refresh: true,
        };

        Self {
            manifest,
            oauth,
            scenario,
            call_count: AtomicUsize::new(0),
        }
    }

    #[must_use]
    pub fn calls(&self) -> usize {
        self.call_count.load(Ordering::SeqCst)
    }

    fn find_model(&self, model_id: &str) -> Result<&ModelDescriptor, ProviderError> {
        self.manifest
            .supported_models
            .iter()
            .find(|m| m.model_id == model_id)
            .ok_or_else(|| {
                ProviderError::InvalidRequest(format!("unknown mock model '{model_id}'"))
            })
    }

    fn check_credential(cred: &ProviderCredential) -> Result<(), ProviderError> {
        let raw = match cred {
            ProviderCredential::ApiKey(k) => k.expose_secret(),
            ProviderCredential::OAuth { access_token, .. } => access_token.expose_secret(),
        };
        if raw.trim().is_empty() || raw.contains("invalid") {
            return Err(ProviderError::Authentication(
                "mock credential rejected".to_owned(),
            ));
        }
        Ok(())
    }

    fn scenario_error(&self) -> Option<ProviderError> {
        match self.scenario {
            MockScenario::Success | MockScenario::StreamSuccess => None,
            MockScenario::RateLimit => Some(ProviderError::RateLimit("mock 429 rate limit".into())),
            MockScenario::QuotaExhausted => {
                Some(ProviderError::QuotaExhausted("mock quota exhausted".into()))
            }
            MockScenario::AuthError => Some(ProviderError::Authentication(
                "mock 401 unauthorized".into(),
            )),
            MockScenario::Timeout => Some(ProviderError::Timeout("mock request timed out".into())),
            MockScenario::Unavailable => {
                Some(ProviderError::Unavailable("mock 503 unavailable".into()))
            }
            MockScenario::InvalidResponse => Some(ProviderError::InvalidResponse(
                "mock malformed upstream payload".into(),
            )),
            MockScenario::ContextLengthExceeded => Some(ProviderError::ContextLength(
                "mock context window exceeded".into(),
            )),
            MockScenario::SafetyRefusal => Some(ProviderError::SafetyRefusal(
                "mock content policy refusal".into(),
            )),
            MockScenario::StreamInterrupted => None,
        }
    }
}

impl ProviderAdapter for MockProvider {
    fn manifest(&self) -> &ProviderManifest {
        &self.manifest
    }

    fn oauth_config(&self) -> Option<&OAuthProviderConfig> {
        Some(&self.oauth)
    }

    fn test_connection<'a>(
        &'a self,
        credential: &'a ProviderCredential,
    ) -> BoxFuture<'a, Result<ConnectionCheckResult, ProviderError>> {
        Box::pin(async move {
            Self::check_credential(credential)?;
            if self.scenario == MockScenario::AuthError {
                return Err(ProviderError::Authentication(
                    "mock provider auth failure".to_owned(),
                ));
            }
            Ok(ConnectionCheckResult {
                ok: true,
                latency_ms: 1,
                detail: format!("mock provider '{}' verified", self.manifest.id),
            })
        })
    }

    fn discover_models<'a>(
        &'a self,
        credential: &'a ProviderCredential,
    ) -> BoxFuture<'a, Result<Vec<ModelDescriptor>, ProviderError>> {
        Box::pin(async move {
            Self::check_credential(credential)?;
            Ok(self.manifest.supported_models.clone())
        })
    }

    fn complete<'a>(
        &'a self,
        credential: &'a ProviderCredential,
        request: &'a CanonicalCompletionRequest,
    ) -> BoxFuture<'a, Result<CanonicalCompletionResponse, ProviderError>> {
        Box::pin(async move {
            self.call_count.fetch_add(1, Ordering::SeqCst);
            Self::check_credential(credential)?;
            let model = self.find_model(&request.model_id)?;
            validate_model_capabilities(model, request)?;

            if let Some(err) = self.scenario_error() {
                return Err(err);
            }

            let reply_text = format!(
                "mock-response:{}:{}:msgs={}",
                self.manifest.id,
                request.model_id,
                request.messages.len()
            );

            Ok(CanonicalCompletionResponse {
                provider_id: self.manifest.id.clone(),
                model_id: request.model_id.clone(),
                message: CanonicalMessage {
                    role: MessageRole::Assistant,
                    parts: vec![ContentPart::Text { text: reply_text }],
                    meta: MessageMeta {
                        provider_id: Some(self.manifest.id.clone()),
                        model_id: Some(request.model_id.clone()),
                        usage_status: UsageStatus::Reported,
                    },
                },
                finish_reason: FinishReason::Stop,
                usage: TokenUsage {
                    prompt_tokens: Some(10),
                    completion_tokens: Some(6),
                    total_tokens: Some(16),
                    status: UsageStatus::Reported,
                },
            })
        })
    }

    fn stream<'a>(
        &'a self,
        credential: &'a ProviderCredential,
        request: &'a CanonicalCompletionRequest,
    ) -> BoxFuture<'a, Result<ProviderStream, ProviderError>> {
        Box::pin(async move {
            self.call_count.fetch_add(1, Ordering::SeqCst);
            Self::check_credential(credential)?;
            let model = self.find_model(&request.model_id)?;
            validate_model_capabilities(model, request)?;

            if let Some(err) = self.scenario_error() {
                return Err(err);
            }

            if self.scenario == MockScenario::StreamInterrupted {
                let items: Vec<Result<CanonicalStreamChunk, ProviderError>> = vec![
                    Ok(CanonicalStreamChunk {
                        delta_text: Some("partial-before-drop ".to_owned()),
                        finish_reason: None,
                        usage: None,
                    }),
                    Err(ProviderError::StreamInterrupted(
                        "mock mid-stream connection reset".to_owned(),
                    )),
                ];
                return Ok(Box::pin(stream::iter(items)) as ProviderStream);
            }

            let items: Vec<Result<CanonicalStreamChunk, ProviderError>> = vec![
                Ok(CanonicalStreamChunk {
                    delta_text: Some("hello ".to_owned()),
                    finish_reason: None,
                    usage: None,
                }),
                Ok(CanonicalStreamChunk {
                    delta_text: Some(format!("from {}", self.manifest.id)),
                    finish_reason: Some(FinishReason::Stop),
                    usage: Some(TokenUsage {
                        prompt_tokens: Some(8),
                        completion_tokens: Some(4),
                        total_tokens: Some(12),
                        status: UsageStatus::Reported,
                    }),
                }),
            ];
            Ok(Box::pin(stream::iter(items)) as ProviderStream)
        })
    }

    fn exchange_oauth_code<'a>(
        &'a self,
        code: &'a str,
        pkce_verifier: &'a SecretString,
        redirect_uri: &'a str,
    ) -> BoxFuture<'a, Result<OAuthTokenResponse, ProviderError>> {
        Box::pin(async move {
            if code.is_empty()
                || pkce_verifier.expose_secret().len() < 32
                || redirect_uri != self.oauth.registered_redirect_uri
            {
                return Err(ProviderError::OAuth(
                    "invalid mock OAuth exchange parameters".to_owned(),
                ));
            }
            Ok(OAuthTokenResponse {
                access_token: SecretString::new(format!("mock-access-{code}")),
                refresh_token: Some(SecretString::new(format!("mock-refresh-{code}"))),
                expires_in_secs: Some(3600),
                granted_scopes: self.oauth.default_scopes.clone(),
            })
        })
    }

    fn refresh_oauth_token<'a>(
        &'a self,
        refresh_token: &'a SecretString,
    ) -> BoxFuture<'a, Result<OAuthTokenResponse, ProviderError>> {
        Box::pin(async move {
            if refresh_token.expose_secret().is_empty() {
                return Err(ProviderError::OAuth("empty mock refresh token".to_owned()));
            }
            Ok(OAuthTokenResponse {
                access_token: SecretString::new("mock-access-refreshed"),
                refresh_token: Some(SecretString::new("mock-refresh-rotated")),
                expires_in_secs: Some(3600),
                granted_scopes: self.oauth.default_scopes.clone(),
            })
        })
    }

    fn revoke_oauth_token<'a>(
        &'a self,
        _token: &'a SecretString,
    ) -> BoxFuture<'a, Result<(), ProviderError>> {
        Box::pin(async move { Ok(()) })
    }
}

#[cfg(test)]
mod tests {
    use futures_util::StreamExt;

    use super::*;

    fn sample_req(model_id: &str, stream: bool) -> CanonicalCompletionRequest {
        CanonicalCompletionRequest {
            model_id: model_id.to_owned(),
            messages: vec![CanonicalMessage {
                role: MessageRole::User,
                parts: vec![ContentPart::Text {
                    text: "ping".to_owned(),
                }],
                meta: MessageMeta::default(),
            }],
            max_tokens: Some(64),
            temperature: Some(0.0),
            stream,
            require_tools: false,
            require_structured_output: false,
        }
    }

    #[tokio::test]
    async fn deterministic_scenarios_match_prd_section_16() {
        let cred = ProviderCredential::ApiKey(SecretString::new("valid-key"));

        let ok_p = MockProvider::new("m1", MockScenario::Success);
        let resp = ok_p.complete(&cred, &sample_req("m1-text", false)).await;
        assert!(resp.is_ok());

        for (scenario, expect_fallback) in [
            (MockScenario::RateLimit, true),
            (MockScenario::QuotaExhausted, true),
            (MockScenario::Unavailable, true),
            (MockScenario::Timeout, true),
            (MockScenario::InvalidResponse, true),
            (MockScenario::AuthError, false),
            (MockScenario::ContextLengthExceeded, false),
            (MockScenario::SafetyRefusal, false),
        ] {
            let p = MockProvider::new("m2", scenario);
            let err = p.complete(&cred, &sample_req("m2-text", false)).await;
            assert!(err.is_err());
            if let Err(err) = err {
                assert_eq!(
                    err.is_fallback_eligible(),
                    expect_fallback,
                    "unexpected fallback eligibility for {scenario:?}"
                );
            }
        }

        // StreamSuccess yields chunks cleanly.
        let s_ok = MockProvider::new("ms", MockScenario::StreamSuccess);
        let stream = s_ok.stream(&cred, &sample_req("ms-text", true)).await;
        assert!(stream.is_ok());
        if let Ok(mut st) = stream {
            let mut count = 0usize;
            while let Some(item) = st.next().await {
                assert!(item.is_ok());
                count += 1;
            }
            assert_eq!(count, 2);
        }

        // StreamInterrupted yields first chunk then StreamInterrupted error.
        let s_drop = MockProvider::new("md", MockScenario::StreamInterrupted);
        let stream = s_drop.stream(&cred, &sample_req("md-text", true)).await;
        assert!(stream.is_ok());
        if let Ok(mut st) = stream {
            let first = st.next().await;
            assert!(matches!(first, Some(Ok(_))));
            let second = st.next().await;
            assert!(matches!(
                second,
                Some(Err(ProviderError::StreamInterrupted(_)))
            ));
        }
    }
}
