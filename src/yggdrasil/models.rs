//! Wire-level JSON request and response DTOs for Yggdrasil endpoints.

use serde::{Deserialize, Serialize};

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
