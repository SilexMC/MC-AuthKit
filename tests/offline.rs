//! Integration tests for offline authentication and account serialization.

#![cfg(feature = "offline")]

use mc_authkit::{Account, SecretToken, offline};

#[test]
fn offline_account_roundtrips_json_and_redacts_secret_debug()
-> Result<(), Box<dyn std::error::Error>> {
    let offline_account = offline::authenticate("Steve")?;
    assert_eq!(
        offline_account.uuid.to_string(),
        "5627dd98-e6be-3c21-b8a8-e92344183641"
    );

    let account = Account::Offline(offline_account);
    assert_eq!(account.username(), "Steve");
    assert!(account.access_token().is_none());

    let serialized = serde_json::to_string(&account)?;
    let deserialized: Account = serde_json::from_str(&serialized)?;
    assert_eq!(account, deserialized);

    let secret = SecretToken::new("super-secret-token");
    assert_eq!(format!("{secret:?}"), "\"[REDACTED]\"");
    assert_eq!(secret.expose_secret(), "super-secret-token");
    Ok(())
}
