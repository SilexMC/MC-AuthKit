//! Offline Minecraft authentication using Mojang's UUIDv3 specification.

use md5::{Digest, Md5};
use uuid::Uuid;

use crate::account::OfflineAccount;
use crate::error::{AuthError, Result};

/// Computes the Mojang offline UUIDv3 for a username.
///
/// Follows Minecraft's standard `UUID.nameUUIDFromBytes(("OfflinePlayer:" + username).getBytes(UTF_8))`
/// algorithm (RFC 4122 version 3, variant 1).
#[must_use]
pub fn offline_uuid(username: &str) -> Uuid {
    let mut hasher = Md5::new();
    hasher.update(b"OfflinePlayer:");
    hasher.update(username.as_bytes());
    let mut bytes: [u8; 16] = hasher.finalize().into();

    // Set UUID version to 3 (MD5 name-based) and variant to RFC 4122.
    bytes[6] = (bytes[6] & 0x0f) | 0x30;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    Uuid::from_bytes(bytes)
}

/// Constructs an [`OfflineAccount`] from a player username.
///
/// Returns [`AuthError::InvalidInput`] if `username` is empty or whitespace-only.
///
/// ```
/// use mc_authkit::offline;
///
/// # fn main() -> mc_authkit::Result<()> {
/// let account = offline::authenticate("Steve")?;
/// assert_eq!(account.username, "Steve");
/// assert_eq!(
///     account.uuid.to_string(),
///     "5627dd98-e6be-3c21-b8a8-e92344183641"
/// );
/// # Ok(())
/// # }
/// ```
pub fn authenticate(username: impl Into<String>) -> Result<OfflineAccount> {
    let username = username.into();
    if username.trim().is_empty() {
        return Err(AuthError::InvalidInput(
            "offline username must not be empty".to_owned(),
        ));
    }

    let uuid = offline_uuid(&username);
    Ok(OfflineAccount { uuid, username })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_mojang_offline_uuid_for_steve() {
        let uuid = offline_uuid("Steve");
        assert_eq!(uuid.to_string(), "5627dd98-e6be-3c21-b8a8-e92344183641");
    }

    #[test]
    fn rejects_empty_username() {
        let err = authenticate("   ");
        assert!(matches!(err, Err(AuthError::InvalidInput(_))));
    }
}
