//! authlib-injector (ALI) metadata discovery and `prefetched` Base64 encoding.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{AuthError, Result};
use crate::yggdrasil::models::YggdrasilErrorResponse;

/// HTTP response header used by authlib-injector to advertise the canonical API root.
pub const ALI_LOCATION_HEADER: &str = "X-Authlib-Injector-API-Location";

/// Maximum number of `X-Authlib-Injector-API-Location` hops followed during discovery.
pub const MAX_ALI_REDIRECTS: usize = 5;

/// Maximum accepted size (in bytes) for an ALI metadata response body (1 MiB).
pub const MAX_METADATA_BODY_BYTES: usize = 1024 * 1024;

/// Maximum length (in bytes) of non-JSON error body snippets retained in [`AuthError::UnexpectedStatus`].
const MAX_ERROR_BODY_SNIPPET_BYTES: usize = 512;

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

/// Normalizes a user-supplied Yggdrasil / authlib-injector server address.
///
/// Defaults to `https://` when no scheme is provided and rejects non-HTTP(S) schemes.
pub fn normalize_server_url(server_url: &str) -> Result<Url> {
    let trimmed = server_url.trim();
    if trimmed.is_empty() {
        return Err(AuthError::InvalidInput(
            "Yggdrasil server URL must not be empty".to_owned(),
        ));
    }

    let candidate = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };

    let url = Url::parse(&candidate)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(AuthError::InvalidInput(format!(
            "unsupported Yggdrasil server URL scheme: {}",
            url.scheme()
        )));
    }
    if url.host_str().is_none() {
        return Err(AuthError::InvalidInput(
            "Yggdrasil server URL must include a host".to_owned(),
        ));
    }

    Ok(url)
}

/// Encodes raw ALI metadata JSON bytes into standard Base64 without altering the payload.
///
/// ```
/// use mc_authkit::yggdrasil::ali::encode_prefetched_metadata;
///
/// let encoded = encode_prefetched_metadata("{}");
/// assert_eq!(encoded, "e30=");
/// ```
#[must_use]
pub fn encode_prefetched_metadata(raw_json: &str) -> String {
    STANDARD.encode(raw_json.as_bytes())
}

/// Discovers the canonical authlib-injector API root and fetches its metadata JSON.
///
/// Follows `X-Authlib-Injector-API-Location` headers (both relative and absolute) up to
/// [`MAX_ALI_REDIRECTS`] hops, guards against redirect loops, enforces
/// [`MAX_METADATA_BODY_BYTES`], validates that the body is a JSON object, and encodes the
/// exact raw JSON into `prefetched_base64`.
pub async fn discover_metadata(
    client: &reqwest::Client,
    server_url: &str,
) -> Result<AliServerMetadata> {
    let mut current_url = normalize_server_url(server_url)?;
    let mut visited: Vec<Url> = Vec::new();
    let mut redirects: usize = 0;

    loop {
        let mut response = client.get(current_url.clone()).send().await?;
        let effective_url = response.url().clone();

        if let Some(header_value) = response.headers().get(ALI_LOCATION_HEADER) {
            let location = header_value
                .to_str()
                .map_err(|_| {
                    AuthError::InvalidInput(format!(
                        "{ALI_LOCATION_HEADER} header contains non-ASCII characters"
                    ))
                })?
                .trim();

            if !location.is_empty() {
                let next_url = effective_url.join(location)?;
                if !matches!(next_url.scheme(), "http" | "https") {
                    return Err(AuthError::InvalidInput(format!(
                        "unsupported scheme in {ALI_LOCATION_HEADER}: {}",
                        next_url.scheme()
                    )));
                }

                if next_url != effective_url && next_url != current_url {
                    if visited.contains(&next_url) {
                        return Err(AuthError::InvalidInput(
                            "ALI metadata discovery redirect loop detected".to_owned(),
                        ));
                    }
                    if redirects >= MAX_ALI_REDIRECTS {
                        return Err(AuthError::InvalidInput(format!(
                            "ALI metadata discovery exceeded maximum of {MAX_ALI_REDIRECTS} redirects"
                        )));
                    }

                    visited.push(current_url);
                    if !visited.contains(&effective_url) {
                        visited.push(effective_url);
                    }
                    current_url = next_url;
                    redirects += 1;
                    continue;
                }
            }
        }

        let status = response.status();
        if !status.is_success() {
            let body = read_bounded_bytes(&mut response, MAX_METADATA_BODY_BYTES).await?;
            let text = String::from_utf8_lossy(&body);
            if let Ok(err_payload) = serde_json::from_str::<YggdrasilErrorResponse>(&text) {
                return Err(AuthError::Yggdrasil {
                    error: err_payload.error,
                    message: err_payload
                        .error_message
                        .or(err_payload.cause)
                        .unwrap_or_default(),
                });
            }
            return Err(AuthError::UnexpectedStatus {
                status: status.as_u16(),
                body: truncate_utf8(&text, MAX_ERROR_BODY_SNIPPET_BYTES),
            });
        }

        let body = read_bounded_bytes(&mut response, MAX_METADATA_BODY_BYTES).await?;
        let raw_json = String::from_utf8(body).map_err(|_| {
            AuthError::InvalidInput("ALI metadata response body is not valid UTF-8".to_owned())
        })?;

        let parsed: serde_json::Value = serde_json::from_str(&raw_json)?;
        if !parsed.is_object() {
            return Err(AuthError::InvalidInput(
                "ALI metadata response must be a JSON object".to_owned(),
            ));
        }

        let prefetched_base64 = encode_prefetched_metadata(&raw_json);
        return Ok(AliServerMetadata {
            api_url: effective_url.to_string(),
            raw_json,
            prefetched_base64,
        });
    }
}

async fn read_bounded_bytes(response: &mut reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(content_length) = response.content_length()
        && content_length > max_bytes as u64
    {
        return Err(AuthError::InvalidInput(format!(
            "ALI metadata response exceeds maximum size of {max_bytes} bytes"
        )));
    }

    let mut buffer = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if buffer.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AuthError::InvalidInput(format!(
                "ALI metadata response exceeds maximum size of {max_bytes} bytes"
            )));
        }
        buffer.extend_from_slice(&chunk);
    }

    Ok(buffer)
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &input[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_urls_with_default_https_scheme() -> std::result::Result<(), AuthError> {
        let url = normalize_server_url("littleskin.cn")?;
        assert_eq!(url.as_str(), "https://littleskin.cn/");

        let explicit_http = normalize_server_url("http://127.0.0.1:8080/api/yggdrasil")?;
        assert_eq!(
            explicit_http.as_str(),
            "http://127.0.0.1:8080/api/yggdrasil"
        );

        let explicit_https = normalize_server_url("  https://auth.example.com/api/yggdrasil/  ")?;
        assert_eq!(
            explicit_https.as_str(),
            "https://auth.example.com/api/yggdrasil/"
        );

        assert!(normalize_server_url("").is_err());
        assert!(normalize_server_url("   ").is_err());
        assert!(normalize_server_url("ftp://example.com").is_err());
        Ok(())
    }

    #[test]
    fn encodes_raw_metadata_json_verbatim() {
        let raw = "{\n  \"meta\": { \"serverName\": \"Example\" }\n}";
        let encoded = encode_prefetched_metadata(raw);
        let decoded = STANDARD.decode(encoded);
        assert_eq!(decoded.ok().as_deref(), Some(raw.as_bytes()));
    }
}
