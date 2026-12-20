//! Shared bounded HTTP body reading and error-snippet truncation helpers.

use crate::error::{AuthError, Result};

/// Maximum accepted response body size (1 MiB) to prevent unbounded memory reads.
pub(crate) const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;

/// Maximum length (in bytes) of non-JSON error body snippets retained in [`AuthError::UnexpectedStatus`].
pub(crate) const MAX_ERROR_BODY_SNIPPET_BYTES: usize = 512;

/// Reads a `reqwest::Response` body up to `max_bytes`, rejecting oversized payloads early.
pub(crate) async fn read_bounded_bytes(
    response: &mut reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    if let Some(content_length) = response.content_length()
        && content_length > max_bytes as u64
    {
        return Err(AuthError::InvalidInput(format!(
            "{label} exceeds maximum size of {max_bytes} bytes"
        )));
    }

    let mut buffer = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if buffer.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AuthError::InvalidInput(format!(
                "{label} exceeds maximum size of {max_bytes} bytes"
            )));
        }
        buffer.extend_from_slice(&chunk);
    }

    Ok(buffer)
}

/// Reads a `reqwest::Response` body up to `max_bytes` and decodes it lossily as UTF-8.
pub(crate) async fn read_bounded_text(
    response: &mut reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<String> {
    let bytes = read_bounded_bytes(response, max_bytes, label).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Truncates `input` on a valid UTF-8 character boundary to at most `max_bytes` bytes
/// (plus `"..."` when truncated).
pub(crate) fn truncate_utf8(input: &str, max_bytes: usize) -> String {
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
    fn truncates_multibyte_utf8_without_panicking() {
        let short = "hello";
        assert_eq!(truncate_utf8(short, 10), "hello");

        let multibyte = "é".repeat(300); // 600 bytes (2 bytes per char)
        let truncated = truncate_utf8(&multibyte, 511);
        assert!(truncated.ends_with("..."));
        assert!(truncated.len() <= 514);
        assert!(truncated.is_char_boundary(truncated.len()));

        let four_byte = "あ".repeat(200); // 600 bytes (3 bytes per char)
        let truncated_4 = truncate_utf8(&four_byte, 5);
        assert_eq!(truncated_4, "あ...");
    }
}
