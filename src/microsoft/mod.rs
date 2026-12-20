//! Microsoft OAuth2, Xbox Live, XSTS, and Minecraft Services authentication.

mod config;
#[cfg(feature = "loopback-server")]
pub mod loopback;
pub mod minecraft;
pub mod oauth;
pub mod xbox;

pub use config::{Endpoints, MicrosoftAuthConfig, MicrosoftAuthStep, RpsTicketPrefix};
#[cfg(feature = "loopback-server")]
pub use loopback::{LoopbackCallback, LoopbackServer};
pub use minecraft::MinecraftAccessToken;
pub use oauth::{AuthCodeChallenge, DeviceCodePrompt, MicrosoftOAuthToken};
pub use xbox::{XblToken, XstsToken};

use crate::account::{MicrosoftAccount, Profile, SecretToken};
use crate::error::{AuthError, Result};
use crate::http::{MAX_ERROR_BODY_SNIPPET_BYTES, truncate_utf8};

/// Entry point for Microsoft authentication flows using a caller-provided [`reqwest::Client`].
#[derive(Debug, Clone)]
pub struct MicrosoftAuth {
    client: reqwest::Client,
    config: MicrosoftAuthConfig,
}

impl MicrosoftAuth {
    /// Creates a new [`MicrosoftAuth`] instance with an injected HTTP client and configuration.
    #[must_use]
    pub fn new(client: reqwest::Client, config: MicrosoftAuthConfig) -> Self {
        Self { client, config }
    }

    /// Returns a reference to the injected [`reqwest::Client`].
    #[must_use]
    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    /// Returns a reference to the active [`MicrosoftAuthConfig`].
    #[must_use]
    pub fn config(&self) -> &MicrosoftAuthConfig {
        &self.config
    }

    /// Stage 1 of the OAuth2 Device Code Flow: requests a user code and verification URI.
    pub async fn request_device_code(&self) -> Result<DeviceCodePrompt> {
        oauth::request_device_code(
            &self.client,
            &self.config.endpoints.device_code_url,
            &self.config.client_id,
            &self.config.scope,
        )
        .await
    }

    /// Stage 2 of the OAuth2 Device Code Flow: polls Microsoft until authorization succeeds or fails.
    ///
    /// Dropping the returned future cancels polling cleanly.
    pub async fn poll_device_code(&self, prompt: &DeviceCodePrompt) -> Result<MicrosoftOAuthToken> {
        oauth::poll_device_code(
            &self.client,
            &self.config.endpoints.token_url,
            &self.config.client_id,
            prompt,
        )
        .await
    }

    /// Stage 1 of the OAuth2 Authorization Code + PKCE Flow (`S256`) using `config.redirect_uri`.
    pub fn build_auth_code_challenge(&self) -> Result<AuthCodeChallenge> {
        let redirect_uri = self.config.redirect_uri.as_deref().ok_or_else(|| {
            AuthError::InvalidInput(
                "MicrosoftAuthConfig::redirect_uri must be set for Authorization Code + PKCE"
                    .to_owned(),
            )
        })?;
        self.build_auth_code_challenge_with_redirect_uri(redirect_uri)
    }

    /// Stage 1 of the OAuth2 Authorization Code + PKCE Flow (`S256`) with an explicit `redirect_uri`.
    ///
    /// Useful when pairing with `loopback::LoopbackServer` (behind the `loopback-server` feature)
    /// bound to an ephemeral port.
    pub fn build_auth_code_challenge_with_redirect_uri(
        &self,
        redirect_uri: &str,
    ) -> Result<AuthCodeChallenge> {
        oauth::build_auth_code_challenge(
            &self.config.endpoints.authorize_url,
            &self.config.client_id,
            redirect_uri,
            &self.config.scope,
        )
    }

    /// Stage 2 of the OAuth2 Authorization Code + PKCE Flow.
    ///
    /// Validates `returned_state` against `challenge.csrf_state` (returning
    /// [`AuthError::CsrfStateMismatch`] on mismatch) and exchanges the authorization code
    /// for a [`MicrosoftOAuthToken`].
    pub async fn exchange_auth_code(
        &self,
        challenge: &AuthCodeChallenge,
        code: &str,
        returned_state: &str,
    ) -> Result<MicrosoftOAuthToken> {
        oauth::exchange_auth_code(
            &self.client,
            &self.config.endpoints.token_url,
            &self.config.client_id,
            &self.config.scope,
            challenge,
            code,
            returned_state,
        )
        .await
    }

    /// Exchanges a Microsoft OAuth2 refresh token for a fresh [`MicrosoftOAuthToken`].
    pub async fn refresh_oauth_token(
        &self,
        refresh_token: &SecretToken,
    ) -> Result<MicrosoftOAuthToken> {
        oauth::refresh_oauth_token(
            &self.client,
            &self.config.endpoints.token_url,
            &self.config.client_id,
            &self.config.scope,
            refresh_token,
        )
        .await
    }

    /// Silently renews an existing [`MicrosoftAccount`] using its stored OAuth2 refresh token,
    /// then runs the four-hop Xbox Live -> XSTS -> Minecraft -> Profile chain.
    ///
    /// If Microsoft does not return a rotated refresh token, the previous refresh token is retained.
    pub async fn refresh_account(
        &self,
        account: &MicrosoftAccount,
        mut on_progress: impl FnMut(MicrosoftAuthStep),
    ) -> Result<MicrosoftAccount> {
        let refresh_token = account.refresh_token.as_ref().ok_or_else(|| {
            AuthError::InvalidInput(
                "MicrosoftAccount does not contain a refresh_token for silent renewal".to_owned(),
            )
        })?;

        on_progress(MicrosoftAuthStep::ExchangingOAuthToken);
        let mut oauth_token = self.refresh_oauth_token(refresh_token).await?;
        if oauth_token.refresh_token.is_none() {
            oauth_token.refresh_token = Some(refresh_token.clone());
        }

        self.complete_with_oauth_token(&oauth_token, on_progress)
            .await
    }

    /// Exchanges a Microsoft OAuth2 access token for an Xbox Live (`XBL`) user token.
    pub async fn exchange_xbl(&self, ms_access_token: &SecretToken) -> Result<XblToken> {
        xbox::exchange_xbl(
            &self.client,
            &self.config.endpoints.xbl_auth_url,
            ms_access_token,
            self.config.rps_ticket_prefix,
        )
        .await
    }

    /// Exchanges an Xbox Live (`XBL`) token for a Minecraft-scoped `XSTS` token.
    pub async fn exchange_xsts(&self, xbl_token: &XblToken) -> Result<XstsToken> {
        xbox::exchange_xsts(
            &self.client,
            &self.config.endpoints.xsts_auth_url,
            xbl_token,
        )
        .await
    }

    /// Exchanges an `XSTS` token for a Minecraft Services access token.
    pub async fn exchange_minecraft_token(
        &self,
        xsts_token: &XstsToken,
    ) -> Result<MinecraftAccessToken> {
        minecraft::exchange_minecraft_token(
            &self.client,
            &self.config.endpoints.minecraft_services_base_url,
            xsts_token,
        )
        .await
    }

    /// Checks whether the authenticated account holds Minecraft entitlements via `/entitlements/mcstore`.
    pub async fn check_ownership(&self, minecraft_access_token: &SecretToken) -> Result<bool> {
        minecraft::check_ownership(
            &self.client,
            &self.config.endpoints.minecraft_services_base_url,
            minecraft_access_token,
        )
        .await
    }

    /// Fetches the authenticated player's Minecraft profile and active skin metadata.
    pub async fn fetch_profile(&self, minecraft_access_token: &SecretToken) -> Result<Profile> {
        minecraft::fetch_profile(
            &self.client,
            &self.config.endpoints.minecraft_services_base_url,
            minecraft_access_token,
        )
        .await
    }

    /// Completes the four-hop authentication chain starting from an already obtained
    /// [`MicrosoftOAuthToken`]:
    ///
    /// 1. [`MicrosoftAuthStep::AuthenticatingXboxLive`] -> Xbox Live (`XBL`)
    /// 2. [`MicrosoftAuthStep::AuthorizingXsts`] -> Xbox Live Security Token (`XSTS`)
    /// 3. [`MicrosoftAuthStep::AuthenticatingMinecraft`] -> Minecraft Services token
    /// 4. [`MicrosoftAuthStep::FetchingProfile`] -> Optional ownership check and player profile
    pub async fn complete_with_oauth_token(
        &self,
        oauth_token: &MicrosoftOAuthToken,
        mut on_progress: impl FnMut(MicrosoftAuthStep),
    ) -> Result<MicrosoftAccount> {
        on_progress(MicrosoftAuthStep::AuthenticatingXboxLive);
        let xbl_token = self.exchange_xbl(&oauth_token.access_token).await?;

        on_progress(MicrosoftAuthStep::AuthorizingXsts);
        let xsts_token = self.exchange_xsts(&xbl_token).await?;

        on_progress(MicrosoftAuthStep::AuthenticatingMinecraft);
        let mc_token = self.exchange_minecraft_token(&xsts_token).await?;

        on_progress(MicrosoftAuthStep::FetchingProfile);
        if self.config.check_ownership {
            let owns_game = self.check_ownership(&mc_token.access_token).await?;
            if !owns_game {
                return Err(AuthError::NoGameOwnership);
            }
        }
        let profile = self.fetch_profile(&mc_token.access_token).await?;

        Ok(MicrosoftAccount {
            profile,
            access_token: mc_token.access_token,
            refresh_token: oauth_token.refresh_token.clone(),
            expires_at: mc_token.expires_at,
            xuid: xsts_token.xuid,
        })
    }
}

pub(crate) fn truncate_error_body(body: &str) -> String {
    truncate_utf8(body, MAX_ERROR_BODY_SNIPPET_BYTES)
}
