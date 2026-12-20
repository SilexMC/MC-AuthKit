//! Internal wire-level JSON request and response DTOs for Yggdrasil endpoints.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::account::{Profile, SecretToken};
use crate::error::{AuthError, Result};

/// Agent descriptor sent in Yggdrasil `/authserver/authenticate` requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct YggdrasilAgent {
    /// Game name (standard value: `"Minecraft"`).
    pub(crate) name: String,
    /// Protocol version (standard value: `1`).
    pub(crate) version: u8,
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
pub(crate) struct YggdrasilProfile {
    /// Player UUID string (typically 32-character hex without hyphens).
    pub(crate) id: String,
    /// Player in-game username.
    pub(crate) name: String,
}

impl YggdrasilProfile {
    /// Converts a domain [`Profile`] into a wire-format [`YggdrasilProfile`].
    #[must_use]
    pub(crate) fn from_profile(profile: &Profile) -> Self {
        Self {
            id: profile.id.simple().to_string(),
            name: profile.name.clone(),
        }
    }

    /// Parses this wire profile into a unified [`Profile`].
    pub(crate) fn try_into_profile(self) -> Result<Profile> {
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

/// Request payload for `POST /authserver/authenticate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuthenticateRequest {
    /// Client agent metadata.
    pub(crate) agent: YggdrasilAgent,
    /// Account username or email address.
    pub(crate) username: String,
    /// Account password (redacted in `Debug` and zeroized on drop).
    pub(crate) password: SecretToken,
    /// Optional client token to associate with the issued session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) client_token: Option<String>,
    /// Whether to include the `user` object in the response.
    pub(crate) request_user: bool,
}

/// Response payload for `POST /authserver/authenticate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuthenticateResponse {
    /// Issued Yggdrasil access token.
    pub(crate) access_token: SecretToken,
    /// Client token associated with the session.
    pub(crate) client_token: String,
    /// Selected game profile, if the server bound one automatically.
    pub(crate) selected_profile: Option<YggdrasilProfile>,
    /// Profiles available for selection on this account.
    #[serde(default)]
    pub(crate) available_profiles: Vec<YggdrasilProfile>,
}

/// Request payload for `POST /authserver/refresh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RefreshRequest {
    /// Current Yggdrasil access token.
    pub(crate) access_token: SecretToken,
    /// Client token bound to the access token.
    pub(crate) client_token: String,
    /// Target profile to bind (only set when binding an unbound token).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) selected_profile: Option<YggdrasilProfile>,
    /// Whether to include the `user` object in the response.
    pub(crate) request_user: bool,
}

/// Response payload for `POST /authserver/refresh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RefreshResponse {
    /// Newly issued Yggdrasil access token.
    pub(crate) access_token: SecretToken,
    /// Client token bound to the renewed session.
    pub(crate) client_token: String,
    /// Selected game profile bound to the renewed token.
    pub(crate) selected_profile: Option<YggdrasilProfile>,
}

/// Request payload for `POST /authserver/validate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ValidateRequest {
    /// Access token to verify.
    pub(crate) access_token: SecretToken,
    /// Optional client token to verify alongside the access token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) client_token: Option<String>,
}

/// Request payload for `POST /authserver/signout`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SignoutRequest {
    /// Account username or email address.
    pub(crate) username: String,
    /// Account password (redacted in `Debug` and zeroized on drop).
    pub(crate) password: SecretToken,
}

/// Wire representation of a Yggdrasil error response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct YggdrasilErrorResponse {
    /// Short error identifier.
    pub(crate) error: String,
    /// Human-readable error message.
    pub(crate) error_message: Option<String>,
    /// Optional underlying cause string.
    pub(crate) cause: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_redacted<T: std::fmt::Debug>(value: &T, raw_secret: &str, label: &str) {
        let rendered = format!("{value:?}");
        assert!(
            !rendered.contains(raw_secret),
            "{label} leaked raw secret in Debug output: {rendered}"
        );
        assert!(
            rendered.contains("[REDACTED]"),
            "{label} missing [REDACTED] marker in Debug output: {rendered}"
        );
    }

    #[test]
    fn default_agent_matches_minecraft_protocol() {
        let agent = YggdrasilAgent::default();
        assert_eq!(agent.name, "Minecraft");
        assert_eq!(agent.version, 1);
    }

    #[test]
    fn wire_dtos_redact_secrets_in_debug() {
        let raw_secret = "SUPER_SECRET_YGGDRASIL_WIRE_TOKEN_987654";

        let auth_req = AuthenticateRequest {
            agent: YggdrasilAgent::default(),
            username: "user@example.invalid".to_owned(),
            password: SecretToken::new(raw_secret),
            client_token: None,
            request_user: true,
        };
        assert_redacted(&auth_req, raw_secret, "AuthenticateRequest");

        let auth_resp = AuthenticateResponse {
            access_token: SecretToken::new(raw_secret),
            client_token: "client-1".to_owned(),
            selected_profile: None,
            available_profiles: Vec::new(),
        };
        assert_redacted(&auth_resp, raw_secret, "AuthenticateResponse");

        let refresh_req = RefreshRequest {
            access_token: SecretToken::new(raw_secret),
            client_token: "client-1".to_owned(),
            selected_profile: None,
            request_user: true,
        };
        assert_redacted(&refresh_req, raw_secret, "RefreshRequest");

        let refresh_resp = RefreshResponse {
            access_token: SecretToken::new(raw_secret),
            client_token: "client-1".to_owned(),
            selected_profile: None,
        };
        assert_redacted(&refresh_resp, raw_secret, "RefreshResponse");

        let validate_req = ValidateRequest {
            access_token: SecretToken::new(raw_secret),
            client_token: None,
        };
        assert_redacted(&validate_req, raw_secret, "ValidateRequest");

        let signout_req = SignoutRequest {
            username: "user@example.invalid".to_owned(),
            password: SecretToken::new(raw_secret),
        };
        assert_redacted(&signout_req, raw_secret, "SignoutRequest");
    }
}
