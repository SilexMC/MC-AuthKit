//! Microsoft OAuth2 flows (Device Code, Authorization Code + PKCE, and token refresh).

use serde::{Deserialize, Serialize};

use crate::account::SecretToken;

/// Device code prompt returned in stage 1 of the OAuth2 Device Code Flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCodePrompt {
    /// Short user-facing code to enter on the verification page.
    pub user_code: String,
    /// Verification URL presented to the user.
    pub verification_uri: String,
    /// Opaque device code used for polling stage 2.
    pub device_code: SecretToken,
    /// Lifetime of the device code in seconds.
    pub expires_in: u64,
    /// Minimum polling interval in seconds.
    pub interval: u64,
    /// Optional human-readable prompt message from Microsoft.
    pub message: Option<String>,
}

/// PKCE challenge state generated in stage 1 of the Authorization Code Flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthCodeChallenge {
    /// Authorization URL to open in a browser.
    pub authorize_url: String,
    /// PKCE code verifier held until stage 2 token exchange.
    pub pkce_verifier: SecretToken,
    /// CSRF state token to validate against the callback query parameter.
    pub csrf_state: String,
}

/// Microsoft OAuth2 token bundle returned by Device Code, Auth Code, or refresh flows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicrosoftOAuthToken {
    /// Microsoft OAuth2 access token.
    pub access_token: SecretToken,
    /// Microsoft OAuth2 refresh token, if `offline_access` was granted.
    pub refresh_token: Option<SecretToken>,
    /// Token lifetime in seconds.
    pub expires_in: u64,
}
