//! Integration tests for Microsoft authentication models and error mappings.

#![cfg(feature = "microsoft")]

use mc_authkit::XstsErrorCode;
use mc_authkit::microsoft::{Endpoints, MicrosoftAuth, MicrosoftAuthConfig, RpsTicketPrefix};

#[test]
fn maps_known_xsts_error_codes() {
    assert_eq!(
        XstsErrorCode::from_xerr(2_148_916_233, ""),
        XstsErrorCode::NoXboxAccount
    );
    assert_eq!(
        XstsErrorCode::from_xerr(2_148_916_235, ""),
        XstsErrorCode::RegionUnavailable
    );
    assert_eq!(
        XstsErrorCode::from_xerr(2_148_916_236, ""),
        XstsErrorCode::AdultVerificationRequired {
            code: 2_148_916_236
        }
    );
    assert_eq!(
        XstsErrorCode::from_xerr(2_148_916_238, ""),
        XstsErrorCode::ChildAccountNeedsFamilyConsent
    );
}

#[test]
fn formats_custom_azure_app_rps_ticket_with_delegated_prefix() {
    let config = MicrosoftAuthConfig::new("example-client-id")
        .with_redirect_uri("http://127.0.0.1:25565/callback")
        .with_endpoints(Endpoints::default());
    let auth = MicrosoftAuth::new(reqwest::Client::new(), config);

    assert_eq!(auth.config().client_id, "example-client-id");
    assert_eq!(auth.config().rps_ticket_prefix, RpsTicketPrefix::Delegated);
    assert_eq!(
        RpsTicketPrefix::Delegated.format_ticket("token-123"),
        "d=token-123"
    );
    assert_eq!(
        RpsTicketPrefix::None.format_ticket("token-123"),
        "token-123"
    );
}
