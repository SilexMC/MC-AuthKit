//! Yggdrasil and authlib-injector (ALI) authentication client.

pub mod ali;
pub mod models;

pub use ali::AliServerMetadata;

use url::Url;
use uuid::Uuid;

use crate::account::{Profile, SecretToken, YggdrasilAccount};
use crate::error::{AuthError, Result};
use crate::http::{
    MAX_ERROR_BODY_SNIPPET_BYTES, MAX_RESPONSE_BODY_BYTES, read_bounded_text, truncate_utf8,
};
use crate::yggdrasil::ali::{discover_metadata, normalize_server_url};
use crate::yggdrasil::models::{
    AuthenticateRequest, AuthenticateResponse, RefreshRequest, RefreshResponse, SignoutRequest,
    ValidateRequest, YggdrasilAgent, YggdrasilErrorResponse, YggdrasilProfile,
};

/// Result of a Yggdrasil `authenticate` call.
///
/// Servers with multiple profiles per account may return [`Self::NeedsProfileSelection`],
/// allowing the caller to present a profile picker before finalizing the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YggdrasilAuthOutcome {
    /// Authentication succeeded with a bound game profile.
    Authenticated(YggdrasilAccount),
    /// Authentication succeeded, but the user must select one of the available profiles.
    NeedsProfileSelection(PendingProfileSelection),
}

/// Intermediate Yggdrasil session waiting for the user to choose a game profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingProfileSelection {
    /// Resolved canonical Yggdrasil API root URL.
    pub api_url: String,
    /// Temporary access token issued by `/authserver/authenticate`.
    pub access_token: SecretToken,
    /// Client token bound to this session.
    pub client_token: String,
    /// Profiles eligible for selection via `/authserver/refresh`.
    pub available_profiles: Vec<Profile>,
    /// Base64-encoded authlib-injector metadata payload (`prefetched`), if discovered.
    pub prefetched_metadata: Option<String>,
}

impl PendingProfileSelection {
    /// Binds one of [`Self::available_profiles`] via `POST /authserver/refresh` and returns
    /// the finalized [`YggdrasilAccount`].
    pub async fn select_profile(
        self,
        client: &reqwest::Client,
        profile_id: Uuid,
    ) -> Result<YggdrasilAccount> {
        let chosen = self
            .available_profiles
            .into_iter()
            .find(|profile| profile.id == profile_id)
            .ok_or_else(|| {
                AuthError::InvalidInput(format!(
                    "profile {profile_id} is not in available profiles"
                ))
            })?;

        let response = send_refresh(
            client,
            &self.api_url,
            self.access_token,
            self.client_token,
            Some(YggdrasilProfile::from_profile(&chosen)),
        )
        .await?;

        let profile = match response.selected_profile {
            Some(wire_profile) => wire_profile.try_into_profile()?,
            None => chosen,
        };

        Ok(YggdrasilAccount {
            api_url: self.api_url,
            profile,
            access_token: response.access_token,
            client_token: response.client_token,
            prefetched_metadata: self.prefetched_metadata,
        })
    }
}

/// Client for Yggdrasil and authlib-injector authentication servers.
#[derive(Debug, Clone)]
pub struct YggdrasilClient {
    client: reqwest::Client,
    api_url: String,
    prefetched_metadata: Option<String>,
}

impl YggdrasilClient {
    /// Creates a new [`YggdrasilClient`] targeting the given canonical Yggdrasil API root URL.
    #[must_use]
    pub fn new(client: reqwest::Client, api_url: impl Into<String>) -> Self {
        Self {
            client,
            api_url: api_url.into(),
            prefetched_metadata: None,
        }
    }

    /// Discovers the canonical API root via authlib-injector (ALI) metadata probing and
    /// returns a configured [`YggdrasilClient`] alongside the discovered [`AliServerMetadata`].
    pub async fn discover(
        client: reqwest::Client,
        server_url: &str,
    ) -> Result<(Self, AliServerMetadata)> {
        let metadata = discover_metadata(&client, server_url).await?;
        let yggdrasil = Self {
            client,
            api_url: metadata.api_url.clone(),
            prefetched_metadata: Some(metadata.prefetched_base64.clone()),
        };
        Ok((yggdrasil, metadata))
    }

    /// Attaches a Base64-encoded authlib-injector `prefetched` metadata payload to this client.
    #[must_use]
    pub fn with_prefetched_metadata(mut self, prefetched: impl Into<String>) -> Self {
        self.prefetched_metadata = Some(prefetched.into());
        self
    }

    /// Returns a reference to the injected [`reqwest::Client`].
    #[must_use]
    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    /// Returns the canonical Yggdrasil API root URL.
    #[must_use]
    pub fn api_url(&self) -> &str {
        &self.api_url
    }

    /// Returns the Base64-encoded authlib-injector `prefetched` metadata, if configured.
    #[must_use]
    pub fn prefetched_metadata(&self) -> Option<&str> {
        self.prefetched_metadata.as_deref()
    }

    /// Authenticates a user with username/email and password via `POST /authserver/authenticate`.
    ///
    /// If `client_token` is `None`, a fresh random UUIDv4 (hex without hyphens) is generated.
    /// Returns [`YggdrasilAuthOutcome::Authenticated`] when a profile is already selected, or
    /// [`YggdrasilAuthOutcome::NeedsProfileSelection`] when the caller must choose a profile.
    pub async fn authenticate(
        &self,
        username: &str,
        password: &str,
        client_token: Option<&str>,
    ) -> Result<YggdrasilAuthOutcome> {
        if username.trim().is_empty() {
            return Err(AuthError::InvalidInput(
                "Yggdrasil username must not be empty".to_owned(),
            ));
        }
        if password.is_empty() {
            return Err(AuthError::InvalidInput(
                "Yggdrasil password must not be empty".to_owned(),
            ));
        }

        let resolved_client_token = match client_token {
            Some(token) if !token.trim().is_empty() => token.to_owned(),
            _ => Uuid::new_v4().simple().to_string(),
        };

        let url = build_endpoint_url(&self.api_url, "authserver/authenticate")?;
        let payload = AuthenticateRequest {
            agent: YggdrasilAgent::default(),
            username: username.to_owned(),
            password: SecretToken::new(password),
            client_token: Some(resolved_client_token),
            request_user: true,
        };

        let mut response = self.client.post(url).json(&payload).send().await?;
        if !response.status().is_success() {
            return Err(decode_error_response(response).await);
        }

        let raw_body = read_bounded_text(
            &mut response,
            MAX_RESPONSE_BODY_BYTES,
            "Yggdrasil authenticate response",
        )
        .await?;
        let body: AuthenticateResponse = serde_json::from_str(&raw_body)?;
        if let Some(selected) = body.selected_profile {
            let profile = selected.try_into_profile()?;
            return Ok(YggdrasilAuthOutcome::Authenticated(YggdrasilAccount {
                api_url: self.api_url.clone(),
                profile,
                access_token: body.access_token,
                client_token: body.client_token,
                prefetched_metadata: self.prefetched_metadata.clone(),
            }));
        }

        let mut available_profiles = Vec::with_capacity(body.available_profiles.len());
        for wire_profile in body.available_profiles {
            available_profiles.push(wire_profile.try_into_profile()?);
        }

        if available_profiles.is_empty() {
            return Err(AuthError::Yggdrasil {
                error: "NoAvailableProfiles".to_owned(),
                message: "account has no available game profiles".to_owned(),
            });
        }

        Ok(YggdrasilAuthOutcome::NeedsProfileSelection(
            PendingProfileSelection {
                api_url: self.api_url.clone(),
                access_token: body.access_token,
                client_token: body.client_token,
                available_profiles,
                prefetched_metadata: self.prefetched_metadata.clone(),
            },
        ))
    }

    /// Renews an existing bound [`YggdrasilAccount`] token via `POST /authserver/refresh`.
    ///
    /// Omits `selectedProfile` in the request so authlib-injector servers preserve the
    /// already-bound profile without rejecting the request.
    pub async fn refresh(&self, account: &YggdrasilAccount) -> Result<YggdrasilAccount> {
        let target_api_url = if account.api_url.trim().is_empty() {
            &self.api_url
        } else {
            &account.api_url
        };

        let response = send_refresh(
            &self.client,
            target_api_url,
            account.access_token.clone(),
            account.client_token.clone(),
            None,
        )
        .await?;

        let profile = match response.selected_profile {
            Some(wire_profile) => wire_profile.try_into_profile()?,
            None => account.profile.clone(),
        };

        Ok(YggdrasilAccount {
            api_url: target_api_url.to_owned(),
            profile,
            access_token: response.access_token,
            client_token: response.client_token,
            prefetched_metadata: account
                .prefetched_metadata
                .clone()
                .or_else(|| self.prefetched_metadata.clone()),
        })
    }

    /// Validates whether an access token is still active via `POST /authserver/validate`.
    ///
    /// Returns `Ok(true)` on HTTP 204 (or other 2xx) and `Ok(false)` on HTTP 403.
    pub async fn validate(
        &self,
        access_token: &SecretToken,
        client_token: Option<&str>,
    ) -> Result<bool> {
        let url = build_endpoint_url(&self.api_url, "authserver/validate")?;
        let payload = ValidateRequest {
            access_token: access_token.clone(),
            client_token: client_token.map(ToOwned::to_owned),
        };

        let response = self.client.post(url).json(&payload).send().await?;
        let status = response.status();
        if status.is_success() {
            return Ok(true);
        }
        if status == reqwest::StatusCode::FORBIDDEN {
            return Ok(false);
        }

        Err(decode_error_response(response).await)
    }

    /// Invalidates all access tokens for an account via `POST /authserver/signout`.
    pub async fn signout(&self, username: &str, password: &str) -> Result<()> {
        if username.trim().is_empty() {
            return Err(AuthError::InvalidInput(
                "Yggdrasil username must not be empty".to_owned(),
            ));
        }
        if password.is_empty() {
            return Err(AuthError::InvalidInput(
                "Yggdrasil password must not be empty".to_owned(),
            ));
        }

        let url = build_endpoint_url(&self.api_url, "authserver/signout")?;
        let payload = SignoutRequest {
            username: username.to_owned(),
            password: SecretToken::new(password),
        };

        let response = self.client.post(url).json(&payload).send().await?;
        if response.status().is_success() {
            return Ok(());
        }

        Err(decode_error_response(response).await)
    }
}

async fn send_refresh(
    client: &reqwest::Client,
    api_url: &str,
    access_token: SecretToken,
    client_token: String,
    selected_profile: Option<YggdrasilProfile>,
) -> Result<RefreshResponse> {
    let url = build_endpoint_url(api_url, "authserver/refresh")?;
    let payload = RefreshRequest {
        access_token,
        client_token,
        selected_profile,
        request_user: true,
    };

    let mut response = client.post(url).json(&payload).send().await?;
    if !response.status().is_success() {
        return Err(decode_error_response(response).await);
    }

    let raw_body = read_bounded_text(
        &mut response,
        MAX_RESPONSE_BODY_BYTES,
        "Yggdrasil refresh response",
    )
    .await?;
    Ok(serde_json::from_str(&raw_body)?)
}

fn build_endpoint_url(api_url: &str, relative_path: &str) -> Result<Url> {
    let mut base = normalize_server_url(api_url)?;
    if !base.path().ends_with('/') {
        let mut path = base.path().to_owned();
        path.push('/');
        base.set_path(&path);
    }
    Ok(base.join(relative_path)?)
}

async fn decode_error_response(mut response: reqwest::Response) -> AuthError {
    let status = response.status().as_u16();
    let body = match read_bounded_text(
        &mut response,
        MAX_RESPONSE_BODY_BYTES,
        "Yggdrasil error response",
    )
    .await
    {
        Ok(text) => text,
        Err(err) => return err,
    };

    if let Ok(err_payload) = serde_json::from_str::<YggdrasilErrorResponse>(&body) {
        return AuthError::Yggdrasil {
            error: err_payload.error,
            message: err_payload
                .error_message
                .or(err_payload.cause)
                .unwrap_or_default(),
        };
    }

    AuthError::UnexpectedStatus {
        status,
        body: truncate_utf8(&body, MAX_ERROR_BODY_SNIPPET_BYTES),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_yggdrasil_endpoint_urls_with_or_without_trailing_slash() -> Result<()> {
        let without_slash = build_endpoint_url(
            "https://example.com/api/yggdrasil",
            "authserver/authenticate",
        )?;
        assert_eq!(
            without_slash.as_str(),
            "https://example.com/api/yggdrasil/authserver/authenticate"
        );

        let with_slash = build_endpoint_url(
            "https://example.com/api/yggdrasil/",
            "authserver/authenticate",
        )?;
        assert_eq!(
            with_slash.as_str(),
            "https://example.com/api/yggdrasil/authserver/authenticate"
        );

        let root_only = build_endpoint_url("http://127.0.0.1:8080", "authserver/validate")?;
        assert_eq!(
            root_only.as_str(),
            "http://127.0.0.1:8080/authserver/validate"
        );
        Ok(())
    }
}
