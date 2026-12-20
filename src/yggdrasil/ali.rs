//! authlib-injector (ALI) metadata discovery and `prefetched` Base64 encoding.

use serde::{Deserialize, Serialize};

/// Discovered authlib-injector server metadata and launch payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliServerMetadata {
    /// Canonical API root URL resolved after following `X-Authlib-Injector-API-Location`.
    pub api_url: String,
    /// Raw metadata JSON text returned by the server.
    pub raw_json: String,
    /// Base64-encoded metadata suitable for `-Dauthlibinjector.yggdrasil.prefetched`.
    pub prefetched_base64: String,
}
