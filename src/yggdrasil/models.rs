//! Wire-level JSON request and response DTOs for Yggdrasil endpoints.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::account::{Profile, SecretToken};
use crate::error::{AuthError, Result};

/// Agent descriptor sent in Yggdrasil `/authserver/authenticate` requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YggdrasilAgent {
    /// Game name (standard value: `"Minecraft"`).
    pub name: String,
    /// Protocol version (standard value: `1`).
    pub version: u8,
}

impl Default for YggdrasilAgent {
    fn default() -> Self {
        Self {
            name: "Minecraft".to_owned(),
            version: 1,
        }
    }
}

/// Wire representation of a Minecraft player profile in Yggdrasil payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YggdrasilProfile {
    /// Player UUID string (typically 32-character hex without hyphens).
    pub id: String,
    /// Player in-game username.
    pub name: String,
}

impl YggdrasilProfile {
    /// Converts a domain [`Profile`] into a wire-format [`YggdrasilProfile`].
    #[must_use]
    pub fn from_profile(profile: &Profile) -> Self {
        Self {
            id: profile.id.simple().to_string(),
            name: profile.name.clone(),
        }
    }

    /// Parses this wire profile into a unified [`Profile`].
    pub fn try_into_profile(self) -> Result<Profile> {
        let id = Uuid::parse_str(&self.id).map_err(|err| {
            AuthError::InvalidInput(format!(
                "invalid Yggdrasil profile UUID '{}': {err}",
                self.id
            ))
        })?;
        Ok(Profile {
            id,
            name: self.name,
            skin: None,
        })
    }
}

/// Optional user property returned when `requestUser` is enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YggdrasilUserProperty {
    /// Property key (for example, `"preferredLanguage"`).
    pub name: String,
    /// Property value.
    pub value: String,
}

/// User metadata returned when `requestUser` is enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YggdrasilUser {
    /// Account user identifier.
    pub id: String,
    /// Associated account properties.
    #[serde(default)]
    pub properties: Vec<YggdrasilUserProperty>,
}

/// Request payload for `POST /authserver/authenticate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticateRequest {
    /// Client agent metadata.
    pub agent: YggdrasilAgent,
    /// Account username or email address.
    pub username: String,
    /// Account password (redacted in `Debug` and zeroized on drop).
    pub password: SecretToken,
    /// Optional client token to associate with the issued session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_token: Option<String>,
    /// Whether to include the `user` object in the response.
    pub request_user: bool,
}

/// Response payload for `POST /authserver/authenticate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticateResponse {
    /// Issued Yggdrasil access token.
    pub access_token: SecretToken,
    /// Client token associated with the session.
    pub client_token: String,
    /// Selected game profile, if the server bound one automatically.
    pub selected_profile: Option<YggdrasilProfile>,
    /// Profiles available for selection on this account.
    #[serde(default)]
    pub available_profiles: Vec<YggdrasilProfile>,
    /// Optional account metadata when `requestUser` was true.
    pub user: Option<YggdrasilUser>,
}

/// Request payload for `POST /authserver/refresh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshRequest {
    /// Current Yggdrasil access token.
    pub access_token: SecretToken,
    /// Client token bound to the access token.
    pub client_token: String,
    /// Target profile to bind (only set when binding an unbound token).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_profile: Option<YggdrasilProfile>,
    /// Whether to include the `user` object in the response.
    pub request_user: bool,
}

/// Response payload for `POST /authserver/refresh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshResponse {
    /// Newly issued Yggdrasil access token.
    pub access_token: SecretToken,
    /// Client token bound to the renewed session.
    pub client_token: String,
    /// Selected game profile bound to the renewed token.
    pub selected_profile: Option<YggdrasilProfile>,
    /// Optional account metadata when `requestUser` was true.
    pub user: Option<YggdrasilUser>,
}

/// Request payload for `POST /authserver/validate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateRequest {
    /// Access token to verify.
    pub access_token: SecretToken,
    /// Optional client token to verify alongside the access token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_token: Option<String>,
}

/// Request payload for `POST /authserver/signout`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignoutRequest {
    /// Account username or email address.
    pub username: String,
    /// Account password (redacted in `Debug` and zeroized on drop).
    pub password: SecretToken,
}

/// Wire representation of a Yggdrasil error response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct YggdrasilErrorResponse {
    /// Short error identifier.
    pub error: String,
    /// Human-readable error message.
    pub error_message: Option<String>,
    /// Optional underlying cause string.
    pub cause: Option<String>,
}
