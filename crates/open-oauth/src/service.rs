use open_core::{
    ActorType, AuditLogId, AuditOutcome, OAuthStateId, ProviderConnectionId, ProviderModelId,
};
use open_provider::{
    AuthMethod, ConnectionCheckResult, ModelDescriptor, ProviderCredential, ProviderError,
    ProviderRegistry, provider_connection_aad,
};
use open_security::{EncryptedSecret, KeyRing, SecretString, hash_token_sha256};
use open_storage::{
    Database, NewAuditLog, NewOAuthState, ProviderConnectionRecord, ProviderModelRecord,
    UpsertProviderCatalog, UpsertProviderConnection, UpsertProviderModel,
};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use url::Url;
use zeroize::Zeroize;

use crate::OAuthError;
use crate::pkce::{generate_oauth_state, generate_pkce_s256};

const OAUTH_STATE_TTL_SECS: i64 = 600;

/// Canonical AAD context for encrypting `oauth_states.encrypted_pkce_verifier`.
#[must_use]
pub fn oauth_state_aad(state_id: &str, workspace_id: &str, provider_id: &str) -> String {
    format!("oauth_state:{state_id}:{workspace_id}:{provider_id}")
}

/// Returned when initiating an OAuth 2.0 + PKCE authorization flow.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthStartResponse {
    pub provider_id: String,
    pub authorization_url: String,
    pub expires_at: String,
}

/// Manages encrypted BYO API key connections, OAuth 2.0 + PKCE lifecycle, model discovery,
/// and provider catalog persistence strictly scoped per workspace.
pub struct ProviderConnectionService;

impl ProviderConnectionService {
    /// Synchronizes all manifests from `registry` into the SQLite `providers` catalog table.
    pub async fn sync_catalog(
        db: &Database,
        registry: &ProviderRegistry,
    ) -> Result<(), OAuthError> {
        for manifest in registry.list_catalog() {
            let auth_methods_json = serde_json::to_string(&manifest.auth_methods)
                .map_err(|err| OAuthError::Validation(err.to_string()))?;
            db.upsert_provider_catalog(&UpsertProviderCatalog {
                id: manifest.id.clone(),
                name: manifest.name.clone(),
                description: manifest.description.clone(),
                auth_methods_json,
                integration_status: manifest.integration_status.as_str().to_owned(),
                runtime_status: manifest.runtime_status.as_str().to_owned(),
                docs_url: manifest.docs_url.clone(),
                verified_at: manifest.verified_at.clone(),
            })
            .await?;
        }
        Ok(())
    }

    /// Connects a verified provider using a user-supplied BYO API key (PRD Section 4.1 & 7.1).
    /// Validates the key via the adapter, encrypts it at rest with AES-256-GCM + AAD,
    /// persists discovered models, and records an audit event without logging the secret.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_byo_api_key(
        db: &Database,
        registry: &ProviderRegistry,
        keyring: &KeyRing,
        workspace_id: &str,
        actor_user_id: Option<&str>,
        provider_id: &str,
        display_name: Option<&str>,
        api_key: &SecretString,
        request_id: Option<String>,
    ) -> Result<(ProviderConnectionRecord, Vec<ProviderModelRecord>), OAuthError> {
        if api_key.expose_secret().trim().is_empty() {
            return Err(OAuthError::Validation("API key cannot be empty".to_owned()));
        }

        let adapter = registry.resolve_connectable_adapter(provider_id)?;
        let manifest = adapter.manifest();
        if !manifest.supports_auth_method(AuthMethod::ApiKey) {
            return Err(OAuthError::Provider(ProviderError::UnsupportedAuthMethod {
                provider_id: provider_id.to_owned(),
                method: AuthMethod::ApiKey.as_str().to_owned(),
            }));
        }

        Self::sync_catalog(db, registry).await?;

        let credential = ProviderCredential::ApiKey(api_key.clone());
        let check = adapter.test_connection(&credential).await?;
        if !check.ok {
            return Err(OAuthError::Provider(ProviderError::Authentication(
                "provider rejected supplied API key".to_owned(),
            )));
        }

        let discovered = adapter.discover_models(&credential).await?;
        let aad = provider_connection_aad(workspace_id, provider_id);
        let encrypted = keyring.encrypt(aad.as_bytes(), api_key.expose_secret().as_bytes())?;

        let now = now_rfc3339()?;
        let conn_id = ProviderConnectionId::generate().as_str().to_owned();
        let conn = db
            .upsert_provider_connection(&UpsertProviderConnection {
                id: conn_id,
                workspace_id: workspace_id.to_owned(),
                provider_id: provider_id.to_owned(),
                display_name: display_name
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&manifest.name)
                    .to_owned(),
                auth_method: AuthMethod::ApiKey.as_str().to_owned(),
                status: "connected".to_owned(),
                key_id: encrypted.key_id,
                encrypted_secret: encrypted.ciphertext,
                encrypted_refresh_token: None,
                scopes_json: "[]".to_owned(),
                token_expires_at: None,
                last_verified_at: Some(now),
                last_error_code: None,
                created_by_user_id: actor_user_id.map(str::to_owned),
            })
            .await?;

        let stored_models =
            persist_models(db, workspace_id, provider_id, &conn.id, &discovered).await?;

        db.append_audit_log(&NewAuditLog {
            id: AuditLogId::generate().as_str().to_owned(),
            workspace_id: Some(workspace_id.to_owned()),
            project_id: None,
            actor_type: actor_type(actor_user_id),
            actor_id: actor_user_id.map(str::to_owned),
            action: "provider.connected".to_owned(),
            resource_type: "provider_connection".to_owned(),
            resource_id: Some(conn.id.clone()),
            outcome: AuditOutcome::Success.as_str().to_owned(),
            request_id,
            ip_addr: None,
            detail_json: format!(
                "{{\"provider_id\":\"{provider_id}\",\"auth_method\":\"api_key\",\"models_discovered\":{}}}",
                stored_models.len()
            ),
        })
        .await?;

        Ok((conn, stored_models))
    }

    /// Starts an OAuth 2.0 + PKCE (S256) authorization flow for a verified OAuth-enabled provider
    /// (PRD Section 7.5). Rejects unverified providers and mismatched redirect URIs.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_oauth_flow(
        db: &Database,
        registry: &ProviderRegistry,
        keyring: &KeyRing,
        workspace_id: &str,
        user_id: &str,
        provider_id: &str,
        requested_redirect_uri: Option<&str>,
        request_id: Option<String>,
    ) -> Result<OAuthStartResponse, OAuthError> {
        let adapter = registry.resolve_connectable_adapter(provider_id)?;
        let manifest = adapter.manifest();
        if !manifest.supports_auth_method(AuthMethod::OAuth) {
            return Err(OAuthError::Provider(ProviderError::UnsupportedAuthMethod {
                provider_id: provider_id.to_owned(),
                method: AuthMethod::OAuth.as_str().to_owned(),
            }));
        }

        let oauth_cfg = adapter.oauth_config().ok_or_else(|| {
            OAuthError::Provider(ProviderError::UnsupportedAuthMethod {
                provider_id: provider_id.to_owned(),
                method: AuthMethod::OAuth.as_str().to_owned(),
            })
        })?;
        oauth_cfg.validate()?;

        // Strict exact match on redirect URI (no arbitrary redirects per PRD Section 7.5).
        if let Some(req_uri) = requested_redirect_uri
            && req_uri.trim() != oauth_cfg.registered_redirect_uri
        {
            return Err(OAuthError::RedirectUriMismatch);
        }

        Self::sync_catalog(db, registry).await?;

        let (state_token, state_hash) = generate_oauth_state()?;
        let pkce = generate_pkce_s256()?;
        let state_id = OAuthStateId::generate().as_str().to_owned();
        let aad = oauth_state_aad(&state_id, workspace_id, provider_id);
        let encrypted_verifier =
            keyring.encrypt(aad.as_bytes(), pkce.verifier.expose_secret().as_bytes())?;

        let expires_at = (OffsetDateTime::now_utc() + Duration::seconds(OAUTH_STATE_TTL_SECS))
            .format(&Rfc3339)
            .map_err(|err| OAuthError::Validation(err.to_string()))?;
        let scopes_json = serde_json::to_string(&oauth_cfg.default_scopes)
            .map_err(|err| OAuthError::Validation(err.to_string()))?;

        db.create_oauth_state(&NewOAuthState {
            id: state_id.clone(),
            workspace_id: workspace_id.to_owned(),
            user_id: user_id.to_owned(),
            provider_id: provider_id.to_owned(),
            state_hash,
            redirect_uri: oauth_cfg.registered_redirect_uri.clone(),
            scopes_json,
            key_id: encrypted_verifier.key_id,
            encrypted_pkce_verifier: encrypted_verifier.ciphertext,
            expires_at: expires_at.clone(),
        })
        .await?;

        let mut auth_url = Url::parse(&oauth_cfg.authorization_url)
            .map_err(|err| OAuthError::Provider(ProviderError::OAuth(err.to_string())))?;
        {
            let mut pairs = auth_url.query_pairs_mut();
            pairs.append_pair("response_type", "code");
            pairs.append_pair("client_id", &oauth_cfg.client_id);
            pairs.append_pair("redirect_uri", &oauth_cfg.registered_redirect_uri);
            if !oauth_cfg.default_scopes.is_empty() {
                pairs.append_pair("scope", &oauth_cfg.default_scopes.join(" "));
            }
            pairs.append_pair("state", state_token.expose_secret());
            pairs.append_pair("code_challenge", &pkce.challenge);
            pairs.append_pair("code_challenge_method", pkce.method);
        }

        db.append_audit_log(&NewAuditLog {
            id: AuditLogId::generate().as_str().to_owned(),
            workspace_id: Some(workspace_id.to_owned()),
            project_id: None,
            actor_type: ActorType::User.as_str().to_owned(),
            actor_id: Some(user_id.to_owned()),
            action: "oauth.started".to_owned(),
            resource_type: "oauth_state".to_owned(),
            resource_id: Some(state_id),
            outcome: AuditOutcome::Success.as_str().to_owned(),
            request_id,
            ip_addr: None,
            detail_json: format!("{{\"provider_id\":\"{provider_id}\"}}"),
        })
        .await?;

        Ok(OAuthStartResponse {
            provider_id: provider_id.to_owned(),
            authorization_url: auth_url.to_string(),
            expires_at,
        })
    }

    /// Handles an OAuth callback with atomic single-use state consumption (anti-replay),
    /// expiry enforcement, workspace/user ownership check, PKCE decryption, token exchange,
    /// encrypted token storage, and model discovery (PRD Section 7.5).
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_oauth_callback(
        db: &Database,
        registry: &ProviderRegistry,
        keyring: &KeyRing,
        provider_id: &str,
        raw_state: &str,
        code: &str,
        caller_workspace_id: &str,
        caller_user_id: &str,
        request_id: Option<String>,
    ) -> Result<(ProviderConnectionRecord, Vec<ProviderModelRecord>), OAuthError> {
        if code.trim().is_empty() {
            return Err(OAuthError::MissingAuthorizationCode);
        }
        if raw_state.trim().is_empty() {
            return Err(OAuthError::InvalidOrReplayedState);
        }

        let state_hash = hash_token_sha256(raw_state.trim());
        let state_record = db
            .consume_oauth_state(provider_id, &state_hash)
            .await?
            .ok_or(OAuthError::InvalidOrReplayedState)?;

        if state_record.workspace_id != caller_workspace_id
            || state_record.user_id != caller_user_id
        {
            return Err(OAuthError::StateOwnerMismatch);
        }

        if is_expired(&state_record.expires_at)? {
            return Err(OAuthError::StateExpired);
        }

        let adapter = registry.resolve_connectable_adapter(provider_id)?;
        let oauth_cfg = adapter.oauth_config().ok_or_else(|| {
            OAuthError::Provider(ProviderError::UnsupportedAuthMethod {
                provider_id: provider_id.to_owned(),
                method: AuthMethod::OAuth.as_str().to_owned(),
            })
        })?;
        if state_record.redirect_uri != oauth_cfg.registered_redirect_uri {
            return Err(OAuthError::RedirectUriMismatch);
        }

        let state_aad = oauth_state_aad(&state_record.id, caller_workspace_id, provider_id);
        let mut pkce_bytes = keyring.decrypt(
            state_aad.as_bytes(),
            &EncryptedSecret {
                key_id: state_record.key_id,
                ciphertext: state_record.encrypted_pkce_verifier,
            },
        )?;
        let pkce_verifier_str = String::from_utf8(pkce_bytes.clone())
            .map_err(|_| OAuthError::Security(open_security::SecurityError::DecryptionFailed))?;
        pkce_bytes.zeroize();
        let pkce_verifier = SecretString::new(pkce_verifier_str);

        let token_resp = adapter
            .exchange_oauth_code(code.trim(), &pkce_verifier, &state_record.redirect_uri)
            .await?;

        let conn_aad = provider_connection_aad(caller_workspace_id, provider_id);
        let enc_access = keyring.encrypt(
            conn_aad.as_bytes(),
            token_resp.access_token.expose_secret().as_bytes(),
        )?;
        let enc_refresh = match &token_resp.refresh_token {
            Some(rt) => Some(
                keyring
                    .encrypt(conn_aad.as_bytes(), rt.expose_secret().as_bytes())?
                    .ciphertext,
            ),
            None => None,
        };

        let token_expires_at = token_resp
            .expires_in_secs
            .map(|secs| {
                let s = i64::try_from(secs).unwrap_or(3600);
                (OffsetDateTime::now_utc() + Duration::seconds(s))
                    .format(&Rfc3339)
                    .map_err(|err| OAuthError::Validation(err.to_string()))
            })
            .transpose()?;
        let scopes_json = serde_json::to_string(&token_resp.granted_scopes)
            .map_err(|err| OAuthError::Validation(err.to_string()))?;

        let credential = ProviderCredential::OAuth {
            access_token: token_resp.access_token,
            refresh_token: token_resp.refresh_token,
        };
        let discovered = adapter.discover_models(&credential).await?;

        let now = now_rfc3339()?;
        let conn = db
            .upsert_provider_connection(&UpsertProviderConnection {
                id: ProviderConnectionId::generate().as_str().to_owned(),
                workspace_id: caller_workspace_id.to_owned(),
                provider_id: provider_id.to_owned(),
                display_name: adapter.manifest().name.clone(),
                auth_method: AuthMethod::OAuth.as_str().to_owned(),
                status: "connected".to_owned(),
                key_id: enc_access.key_id,
                encrypted_secret: enc_access.ciphertext,
                encrypted_refresh_token: enc_refresh,
                scopes_json,
                token_expires_at,
                last_verified_at: Some(now),
                last_error_code: None,
                created_by_user_id: Some(caller_user_id.to_owned()),
            })
            .await?;

        let stored_models =
            persist_models(db, caller_workspace_id, provider_id, &conn.id, &discovered).await?;

        db.append_audit_log(&NewAuditLog {
            id: AuditLogId::generate().as_str().to_owned(),
            workspace_id: Some(caller_workspace_id.to_owned()),
            project_id: None,
            actor_type: ActorType::User.as_str().to_owned(),
            actor_id: Some(caller_user_id.to_owned()),
            action: "oauth.connected".to_owned(),
            resource_type: "provider_connection".to_owned(),
            resource_id: Some(conn.id.clone()),
            outcome: AuditOutcome::Success.as_str().to_owned(),
            request_id,
            ip_addr: None,
            detail_json: format!(
                "{{\"provider_id\":\"{provider_id}\",\"models_discovered\":{}}}",
                stored_models.len()
            ),
        })
        .await?;

        Ok((conn, stored_models))
    }

    /// Refreshes an OAuth provider connection using its encrypted refresh token.
    pub async fn refresh_oauth_connection(
        db: &Database,
        registry: &ProviderRegistry,
        keyring: &KeyRing,
        workspace_id: &str,
        provider_id: &str,
        actor_user_id: Option<&str>,
        request_id: Option<String>,
    ) -> Result<ProviderConnectionRecord, OAuthError> {
        let conn = db
            .find_provider_connection(workspace_id, provider_id)
            .await?
            .ok_or_else(|| OAuthError::ConnectionNotFound(provider_id.to_owned()))?;

        if conn.auth_method != AuthMethod::OAuth.as_str() {
            return Err(OAuthError::Provider(ProviderError::UnsupportedAuthMethod {
                provider_id: provider_id.to_owned(),
                method: "oauth_refresh".to_owned(),
            }));
        }

        let Some(ref enc_rt) = conn.encrypted_refresh_token else {
            return Err(OAuthError::MissingRefreshToken);
        };

        let adapter = registry.resolve_connectable_adapter(provider_id)?;
        let aad = provider_connection_aad(workspace_id, provider_id);
        let mut rt_bytes = keyring.decrypt(
            aad.as_bytes(),
            &EncryptedSecret {
                key_id: conn.key_id.clone(),
                ciphertext: enc_rt.clone(),
            },
        )?;
        let rt_str = String::from_utf8(rt_bytes.clone())
            .map_err(|_| OAuthError::Security(open_security::SecurityError::DecryptionFailed))?;
        rt_bytes.zeroize();
        let refresh_secret = SecretString::new(rt_str);

        let token_resp = adapter.refresh_oauth_token(&refresh_secret).await?;

        let enc_access = keyring.encrypt(
            aad.as_bytes(),
            token_resp.access_token.expose_secret().as_bytes(),
        )?;
        let next_enc_refresh = match token_resp.refresh_token {
            Some(new_rt) => Some(
                keyring
                    .encrypt(aad.as_bytes(), new_rt.expose_secret().as_bytes())?
                    .ciphertext,
            ),
            None => Some(
                keyring
                    .encrypt(aad.as_bytes(), refresh_secret.expose_secret().as_bytes())?
                    .ciphertext,
            ),
        };

        let token_expires_at = token_resp
            .expires_in_secs
            .map(|secs| {
                let s = i64::try_from(secs).unwrap_or(3600);
                (OffsetDateTime::now_utc() + Duration::seconds(s))
                    .format(&Rfc3339)
                    .map_err(|err| OAuthError::Validation(err.to_string()))
            })
            .transpose()?;
        let scopes_json = if token_resp.granted_scopes.is_empty() {
            conn.scopes_json
        } else {
            serde_json::to_string(&token_resp.granted_scopes)
                .map_err(|err| OAuthError::Validation(err.to_string()))?
        };

        let now = now_rfc3339()?;
        let updated = db
            .upsert_provider_connection(&UpsertProviderConnection {
                id: conn.id,
                workspace_id: workspace_id.to_owned(),
                provider_id: provider_id.to_owned(),
                display_name: conn.display_name,
                auth_method: conn.auth_method,
                status: "connected".to_owned(),
                key_id: enc_access.key_id,
                encrypted_secret: enc_access.ciphertext,
                encrypted_refresh_token: next_enc_refresh,
                scopes_json,
                token_expires_at,
                last_verified_at: Some(now),
                last_error_code: None,
                created_by_user_id: conn.created_by_user_id,
            })
            .await?;

        db.append_audit_log(&NewAuditLog {
            id: AuditLogId::generate().as_str().to_owned(),
            workspace_id: Some(workspace_id.to_owned()),
            project_id: None,
            actor_type: actor_type(actor_user_id),
            actor_id: actor_user_id.map(str::to_owned),
            action: "oauth.refreshed".to_owned(),
            resource_type: "provider_connection".to_owned(),
            resource_id: Some(updated.id.clone()),
            outcome: AuditOutcome::Success.as_str().to_owned(),
            request_id,
            ip_addr: None,
            detail_json: format!("{{\"provider_id\":\"{provider_id}\"}}"),
        })
        .await?;

        Ok(updated)
    }

    /// Decrypts a workspace's stored provider credential in memory and tests it via the adapter.
    pub async fn test_connection(
        db: &Database,
        registry: &ProviderRegistry,
        keyring: &KeyRing,
        workspace_id: &str,
        provider_id: &str,
    ) -> Result<ConnectionCheckResult, OAuthError> {
        let adapter = registry.resolve_connectable_adapter(provider_id)?;
        let credential =
            Self::decrypt_connection_credential(db, keyring, workspace_id, provider_id).await?;

        match adapter.test_connection(&credential).await {
            Ok(result) => {
                let now = now_rfc3339()?;
                let status = if result.ok { "connected" } else { "error" };
                let err_code = if result.ok {
                    None
                } else {
                    Some("provider_auth_failed")
                };
                let _ = db
                    .update_provider_connection_status(
                        workspace_id,
                        provider_id,
                        status,
                        Some(&now),
                        err_code,
                    )
                    .await;
                Ok(result)
            }
            Err(err) => {
                let _ = db
                    .update_provider_connection_status(
                        workspace_id,
                        provider_id,
                        "error",
                        None,
                        Some(err.code()),
                    )
                    .await;
                Err(OAuthError::Provider(err))
            }
        }
    }

    /// Revokes OAuth token upstream (when applicable), wipes encrypted secrets, marks connection
    /// `revoked`, removes discovered models, and records an audit event.
    pub async fn disconnect_provider(
        db: &Database,
        registry: &ProviderRegistry,
        keyring: &KeyRing,
        workspace_id: &str,
        provider_id: &str,
        actor_user_id: Option<&str>,
        request_id: Option<String>,
    ) -> Result<(), OAuthError> {
        let conn = db
            .find_provider_connection(workspace_id, provider_id)
            .await?
            .ok_or_else(|| OAuthError::ConnectionNotFound(provider_id.to_owned()))?;

        if conn.auth_method == AuthMethod::OAuth.as_str()
            && conn.status == "connected"
            && let Ok(adapter) = registry.resolve_connectable_adapter(provider_id)
            && let Ok(ProviderCredential::OAuth { access_token, .. }) =
                Self::decrypt_connection_credential(db, keyring, workspace_id, provider_id).await
        {
            let _ = adapter.revoke_oauth_token(&access_token).await;
        }

        let disconnected = db
            .disconnect_provider_connection(workspace_id, provider_id)
            .await?;
        if !disconnected {
            return Err(OAuthError::ConnectionNotFound(provider_id.to_owned()));
        }

        db.append_audit_log(&NewAuditLog {
            id: AuditLogId::generate().as_str().to_owned(),
            workspace_id: Some(workspace_id.to_owned()),
            project_id: None,
            actor_type: actor_type(actor_user_id),
            actor_id: actor_user_id.map(str::to_owned),
            action: "provider.disconnected".to_owned(),
            resource_type: "provider_connection".to_owned(),
            resource_id: Some(conn.id),
            outcome: AuditOutcome::Success.as_str().to_owned(),
            request_id,
            ip_addr: None,
            detail_json: format!("{{\"provider_id\":\"{provider_id}\"}}"),
        })
        .await?;

        Ok(())
    }

    /// Decrypts the stored credential for `(workspace_id, provider_id)` transiently in memory.
    pub async fn decrypt_connection_credential(
        db: &Database,
        keyring: &KeyRing,
        workspace_id: &str,
        provider_id: &str,
    ) -> Result<ProviderCredential, OAuthError> {
        let conn = db
            .find_provider_connection(workspace_id, provider_id)
            .await?
            .ok_or_else(|| OAuthError::ConnectionNotFound(provider_id.to_owned()))?;

        if conn.status != "connected" {
            return Err(OAuthError::ConnectionInactive(conn.status));
        }

        let aad = provider_connection_aad(workspace_id, provider_id);
        let mut secret_bytes = keyring.decrypt(
            aad.as_bytes(),
            &EncryptedSecret {
                key_id: conn.key_id.clone(),
                ciphertext: conn.encrypted_secret,
            },
        )?;
        let secret_str = String::from_utf8(secret_bytes.clone())
            .map_err(|_| OAuthError::Security(open_security::SecurityError::DecryptionFailed))?;
        secret_bytes.zeroize();
        let primary = SecretString::new(secret_str);

        if conn.auth_method == AuthMethod::OAuth.as_str() {
            let refresh_token = match conn.encrypted_refresh_token {
                Some(rt_ct) if !rt_ct.is_empty() => {
                    let mut rt_bytes = keyring.decrypt(
                        aad.as_bytes(),
                        &EncryptedSecret {
                            key_id: conn.key_id,
                            ciphertext: rt_ct,
                        },
                    )?;
                    let rt_str = String::from_utf8(rt_bytes.clone()).map_err(|_| {
                        OAuthError::Security(open_security::SecurityError::DecryptionFailed)
                    })?;
                    rt_bytes.zeroize();
                    Some(SecretString::new(rt_str))
                }
                _ => None,
            };
            Ok(ProviderCredential::OAuth {
                access_token: primary,
                refresh_token,
            })
        } else {
            Ok(ProviderCredential::ApiKey(primary))
        }
    }
}

async fn persist_models(
    db: &Database,
    workspace_id: &str,
    provider_id: &str,
    connection_id: &str,
    models: &[ModelDescriptor],
) -> Result<Vec<ProviderModelRecord>, OAuthError> {
    let mut to_insert = Vec::with_capacity(models.len());
    for m in models {
        let capabilities_json = serde_json::to_string(&m.capabilities)
            .map_err(|err| OAuthError::Validation(err.to_string()))?;
        to_insert.push(UpsertProviderModel {
            id: ProviderModelId::generate().as_str().to_owned(),
            workspace_id: workspace_id.to_owned(),
            provider_id: provider_id.to_owned(),
            connection_id: connection_id.to_owned(),
            model_id: m.model_id.clone(),
            display_name: m.display_name.clone(),
            context_window: m.context_window.map(i64::from),
            max_input_tokens: m.max_input_tokens.map(i64::from),
            max_output_tokens: m.max_output_tokens.map(i64::from),
            capabilities_json,
            is_enabled: true,
            is_available: m.available,
            last_verified_at: m.last_verified_at.clone(),
        });
    }

    db.replace_provider_models(workspace_id, provider_id, &to_insert)
        .await?;
    Ok(db
        .list_provider_models_in_workspace(workspace_id, Some(provider_id))
        .await?)
}

fn actor_type(user_id: Option<&str>) -> String {
    if user_id.is_some() {
        ActorType::User.as_str().to_owned()
    } else {
        ActorType::System.as_str().to_owned()
    }
}

fn now_rfc3339() -> Result<String, OAuthError> {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|err| OAuthError::Validation(err.to_string()))
}

fn is_expired(rfc3339: &str) -> Result<bool, OAuthError> {
    let parsed =
        OffsetDateTime::parse(rfc3339, &Rfc3339).map_err(|_| OAuthError::InvalidOrReplayedState)?;
    Ok(parsed <= OffsetDateTime::now_utc())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use open_config::StorageConfig;
    use open_identity::{IdentityService, SetupRequest};
    use open_mock_providers::{MockProvider, MockScenario};
    use open_security::{KeyRing, MasterKey, MasterKeySource};
    use tempfile::TempDir;

    use super::*;

    async fn setup_fixture() -> Option<(
        TempDir,
        Database,
        KeyRing,
        ProviderRegistry,
        open_identity::SetupResult,
    )> {
        let tmp = TempDir::new().ok()?;
        let db = Database::connect_and_migrate(&StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            database_path: None,
            max_connections: 4,
            busy_timeout_ms: 5_000,
        })
        .await
        .ok()?;
        let key = MasterKey::generate("v1").ok()?;
        let ring = KeyRing::from_single(key, MasterKeySource::InMemory);
        let setup = IdentityService::bootstrap_setup(
            &db,
            &ring,
            SetupRequest {
                username: "admin".to_owned(),
                email: None,
                workspace_name: "Default".to_owned(),
                project_name: "Default".to_owned(),
            },
            "strong-admin-password-m3",
        )
        .await
        .ok()?;

        let mut reg = ProviderRegistry::built_in_catalog();
        let mock = Arc::new(MockProvider::new("mock_alpha", MockScenario::Success));
        reg.register_adapter(mock).ok()?;
        Some((tmp, db, ring, reg, setup))
    }

    #[tokio::test]
    async fn byo_api_key_encrypts_at_rest_rotates_and_disconnects_cleanly() {
        let env = setup_fixture().await;
        assert!(env.is_some());
        let Some((_tmp, db, ring, reg, setup)) = env else {
            return;
        };

        // Unverified built-in provider must be rejected.
        let unverified = ProviderConnectionService::connect_byo_api_key(
            &db,
            &reg,
            &ring,
            &setup.workspace.id,
            Some(setup.admin_user_id.as_str()),
            "openai",
            None,
            &SecretString::new("sk-test-valid"),
            None,
        )
        .await;
        assert!(matches!(
            unverified,
            Err(OAuthError::Provider(ProviderError::NotSupported { .. }))
        ));

        // Connect verified mock provider with BYO key.
        let connected = ProviderConnectionService::connect_byo_api_key(
            &db,
            &reg,
            &ring,
            &setup.workspace.id,
            Some(setup.admin_user_id.as_str()),
            "mock_alpha",
            Some("Mock Alpha"),
            &SecretString::new("valid-mock-key-123"),
            Some("req-conn-1".to_owned()),
        )
        .await;
        assert!(connected.is_ok(), "connect failed: {connected:?}");
        let Ok((conn, models)) = connected else {
            return;
        };
        assert_eq!(conn.status, "connected");
        assert_eq!(conn.key_id, "v1");
        assert_ne!(conn.encrypted_secret, b"valid-mock-key-123");
        assert!(!models.is_empty());

        // Rotate master key v1 -> v2 and confirm connection still tests cleanly!
        let new_key = MasterKey::generate("v2").ok();
        assert!(new_key.is_some());
        let Some(new_key) = new_key else {
            return;
        };
        let rotated = IdentityService::rotate_master_key(&db, &ring, new_key).await;
        assert!(rotated.is_ok());
        let Ok((ring_v2, rot_res)) = rotated else {
            return;
        };
        assert_eq!(rot_res.new_key_id, "v2");
        assert_eq!(rot_res.rotated_records, 2); // canary + provider connection

        let test_res = ProviderConnectionService::test_connection(
            &db,
            &reg,
            &ring_v2,
            &setup.workspace.id,
            "mock_alpha",
        )
        .await;
        assert!(matches!(test_res, Ok(ref r) if r.ok));

        // Disconnect wipes secret and removes models.
        let disc = ProviderConnectionService::disconnect_provider(
            &db,
            &reg,
            &ring_v2,
            &setup.workspace.id,
            "mock_alpha",
            Some(setup.admin_user_id.as_str()),
            None,
        )
        .await;
        assert!(disc.is_ok());
        let after_models = db
            .list_provider_models_in_workspace(&setup.workspace.id, Some("mock_alpha"))
            .await;
        assert!(matches!(after_models, Ok(ref v) if v.is_empty()));

        db.close().await;
    }

    #[tokio::test]
    async fn oauth_pkce_prevents_redirect_tampering_and_callback_replay() {
        let env = setup_fixture().await;
        assert!(env.is_some());
        let Some((_tmp, db, ring, reg, setup)) = env else {
            return;
        };

        // Arbitrary redirect URI MUST be rejected.
        let bad_redir = ProviderConnectionService::start_oauth_flow(
            &db,
            &reg,
            &ring,
            &setup.workspace.id,
            setup.admin_user_id.as_str(),
            "mock_alpha",
            Some("https://evil.example/steal"),
            None,
        )
        .await;
        assert!(matches!(bad_redir, Err(OAuthError::RedirectUriMismatch)));

        // Valid OAuth start returns URL containing S256 challenge & state.
        let start = ProviderConnectionService::start_oauth_flow(
            &db,
            &reg,
            &ring,
            &setup.workspace.id,
            setup.admin_user_id.as_str(),
            "mock_alpha",
            None,
            Some("req-oauth-1".to_owned()),
        )
        .await;
        assert!(start.is_ok(), "oauth start failed: {start:?}");
        let Ok(start) = start else {
            return;
        };

        let parsed_url = Url::parse(&start.authorization_url).ok();
        assert!(parsed_url.is_some());
        let state_param = parsed_url.as_ref().and_then(|u| {
            u.query_pairs()
                .find(|(k, _)| k == "state")
                .map(|(_, v)| v.into_owned())
        });
        assert!(state_param.is_some());
        let Some(state_param) = state_param else {
            return;
        };

        // First callback succeeds and persists encrypted OAuth tokens.
        let cb = ProviderConnectionService::handle_oauth_callback(
            &db,
            &reg,
            &ring,
            "mock_alpha",
            &state_param,
            "mock-auth-code-ok",
            &setup.workspace.id,
            setup.admin_user_id.as_str(),
            Some("req-oauth-cb-1".to_owned()),
        )
        .await;
        assert!(cb.is_ok(), "oauth callback failed: {cb:?}");
        if let Ok((conn, models)) = cb {
            assert_eq!(conn.auth_method, "oauth");
            assert_eq!(conn.status, "connected");
            assert!(conn.encrypted_refresh_token.is_some());
            assert!(!models.is_empty());
        }

        // Replaying the exact same state MUST fail immediately!
        let replay = ProviderConnectionService::handle_oauth_callback(
            &db,
            &reg,
            &ring,
            "mock_alpha",
            &state_param,
            "mock-auth-code-ok",
            &setup.workspace.id,
            setup.admin_user_id.as_str(),
            None,
        )
        .await;
        assert!(matches!(replay, Err(OAuthError::InvalidOrReplayedState)));

        // Refresh token updates stored encrypted access token.
        let refreshed = ProviderConnectionService::refresh_oauth_connection(
            &db,
            &reg,
            &ring,
            &setup.workspace.id,
            "mock_alpha",
            Some(setup.admin_user_id.as_str()),
            None,
        )
        .await;
        assert!(refreshed.is_ok());

        // Revoke & disconnect cleans up.
        let disc = ProviderConnectionService::disconnect_provider(
            &db,
            &reg,
            &ring,
            &setup.workspace.id,
            "mock_alpha",
            Some(setup.admin_user_id.as_str()),
            None,
        )
        .await;
        assert!(disc.is_ok());

        db.close().await;
    }
}
