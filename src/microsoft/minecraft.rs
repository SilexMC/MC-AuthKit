//! Minecraft Services token exchange, ownership verification, and profile models.

use chrono::{DateTime, Utc};

use crate::account::SecretToken;

/// Minecraft Services access token exchanged from an XSTS token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinecraftAccessToken {
    /// Bearer access token used for Minecraft profile APIs and game launch.
    pub access_token: SecretToken,
    /// Expiration timestamp of the access token.
    pub expires_at: DateTime<Utc>,
}
