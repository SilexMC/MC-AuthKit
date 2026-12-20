//! Microsoft OAuth2, Xbox Live, XSTS, and Minecraft Services authentication.

#[cfg(feature = "loopback-server")]
pub mod loopback;
pub mod minecraft;
pub mod oauth;
pub mod xbox;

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
            endpoints: Endpoints::default(),
        }
    }

    /// Sets the OAuth2 redirect URI for Authorization Code + PKCE flows.
    #[must_use]
    pub fn with_redirect_uri(mut self, redirect_uri: impl Into<String>) -> Self {
        self.redirect_uri = Some(redirect_uri.into());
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
}
