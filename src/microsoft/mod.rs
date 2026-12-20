//! Microsoft OAuth2, Xbox Live, XSTS, and Minecraft Services authentication.

#[cfg(feature = "loopback-server")]
pub mod loopback;
pub mod minecraft;
pub mod oauth;
pub mod xbox;

use crate::account::{MicrosoftAccount, Profile, SecretToken};
use crate::error::{AuthError, Result};
use crate::microsoft::minecraft::MinecraftAccessToken;
use crate::microsoft::oauth::MicrosoftOAuthToken;
use crate::microsoft::xbox::{XblToken, XstsToken};

/// Maximum length (in bytes) of non-JSON error body snippets retained in [`AuthError::UnexpectedStatus`].
const MAX_ERROR_BODY_SNIPPET_BYTES: usize = 512;

/// Prefix applied to the Microsoft access token in the Xbox Live `RpsTicket` field.
///
/// Custom Azure App registrations require the `d=` prefix (`RpsTicketPrefix::Delegated`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RpsTicketPrefix {
    /// Prepends `d=` to the OAuth2 access token (required for custom Azure Apps).
    #[default]
    Delegated,
    /// Sends the raw access token without a prefix.
    None,
}

impl RpsTicketPrefix {
    /// Formats a raw Microsoft OAuth2 access token for the Xbox Live `RpsTicket` field.
    #[must_use]
    pub fn format_ticket(self, access_token: &str) -> String {
        match self {
            Self::Delegated => format!("d={access_token}"),
            Self::None => access_token.to_owned(),
        }
    }
}

/// Overridable service endpoints used by the Microsoft authentication flow.
///
/// Defaults point to Microsoft, Xbox Live, and Minecraft production hosts.
/// Custom endpoints can be supplied for deterministic `wiremock` integration tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    /// Microsoft OAuth2 device code endpoint.
    pub device_code_url: String,
    /// Microsoft OAuth2 authorize endpoint.
    pub authorize_url: String,
    /// Microsoft OAuth2 token endpoint.
    pub token_url: String,
    /// Xbox Live user authentication endpoint.
    pub xbl_auth_url: String,
    /// Xbox Live XSTS authorization endpoint.
    pub xsts_auth_url: String,
    /// Minecraft Services base URL (without trailing slash).
    pub minecraft_services_base_url: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            device_code_url: "https://login.microsoftonline.com/consumers/oauth2/v2.0/devicecode"
                .to_owned(),
            authorize_url: "https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize"
                .to_owned(),
            token_url: "https://login.microsoftonline.com/consumers/oauth2/v2.0/token".to_owned(),
            xbl_auth_url: "https://user.auth.xboxlive.com/user/authenticate".to_owned(),
            xsts_auth_url: "https://xsts.auth.xboxlive.com/xsts/authorize".to_owned(),
            minecraft_services_base_url: "https://api.minecraftservices.com".to_owned(),
        }
    }
}

/// Progress milestones emitted during the multi-step Microsoft authentication flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MicrosoftAuthStep {
    /// Waiting for or exchanging the Microsoft OAuth2 token.
    ExchangingOAuthToken,
    /// Authenticating with Xbox Live (XBL).
    AuthenticatingXboxLive,
    /// Authorizing an Xbox Live Security Token (XSTS).
    AuthorizingXsts,
    /// Exchanging the XSTS token for a Minecraft Services access token.
    AuthenticatingMinecraft,
    /// Verifying game ownership and fetching the Minecraft player profile.
    FetchingProfile,
}

/// Configuration for [`MicrosoftAuth`].
///
/// Callers must supply their own Azure App `client_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MicrosoftAuthConfig {
    /// Azure App registration client ID.
    pub client_id: String,
    /// Optional OAuth2 redirect URI (required for Authorization Code + PKCE).
    pub redirect_uri: Option<String>,
    /// OAuth2 scope string (defaults to `"XboxLive.signin offline_access"`).
    pub scope: String,
    /// Prefix used for Xbox Live `RpsTicket` formatting.
    pub rps_ticket_prefix: RpsTicketPrefix,
    /// Whether high-level orchestration should call `/entitlements/mcstore` before fetching the profile.
    ///
    /// Defaults to `false` because `/minecraft/profile` already returns HTTP 404 when no game
    /// profile exists, and Xbox Game Pass accounts may return an empty entitlement list.
    pub check_ownership: bool,
    /// Target service endpoints.
    pub endpoints: Endpoints,
}

impl MicrosoftAuthConfig {
    /// Creates a new configuration with the given Azure App `client_id`.
    #[must_use]
    pub fn new(client_id: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            redirect_uri: None,
            scope: "XboxLive.signin offline_access".to_owned(),
            rps_ticket_prefix: RpsTicketPrefix::Delegated,
            check_ownership: false,
            endpoints: Endpoints::default(),
        }
    }

    /// Sets the OAuth2 redirect URI for Authorization Code + PKCE flows.
    #[must_use]
    pub fn with_redirect_uri(mut self, redirect_uri: impl Into<String>) -> Self {
        self.redirect_uri = Some(redirect_uri.into());
        self
    }

    /// Overrides the `RpsTicket` prefix applied during Xbox Live authentication.
    #[must_use]
    pub fn with_rps_ticket_prefix(mut self, rps_ticket_prefix: RpsTicketPrefix) -> Self {
        self.rps_ticket_prefix = rps_ticket_prefix;
        self
    }

    /// Enables or disables the optional `/entitlements/mcstore` check during orchestration.
    #[must_use]
    pub fn with_ownership_check(mut self, check_ownership: bool) -> Self {
        self.check_ownership = check_ownership;
        self
    }

    /// Overrides the default service endpoints (useful for testing).
    #[must_use]
    pub fn with_endpoints(mut self, endpoints: Endpoints) -> Self {
        self.endpoints = endpoints;
        self
    }
}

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
    if body.len() <= MAX_ERROR_BODY_SNIPPET_BYTES {
        return body.to_owned();
    }

    let mut end = MAX_ERROR_BODY_SNIPPET_BYTES;
    while !body.is_char_boundary(end) {
        end -= 1;
    }

    let mut snippet = body[..end].to_owned();
    snippet.push_str("...");
    snippet
}
