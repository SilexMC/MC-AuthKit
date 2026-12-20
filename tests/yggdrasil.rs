//! Integration tests for Yggdrasil / authlib-injector discovery and authentication flows.

#![cfg(feature = "yggdrasil")]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mc_authkit::yggdrasil::ali::{ALI_LOCATION_HEADER, MAX_METADATA_BODY_BYTES, discover_metadata};
use mc_authkit::yggdrasil::models::{AuthenticateRequest, SignoutRequest, YggdrasilAgent};
use mc_authkit::yggdrasil::{YggdrasilAuthOutcome, YggdrasilClient};
use mc_authkit::{AuthError, Profile, SecretToken, YggdrasilAccount};
use serde_json::json;
use uuid::Uuid;
use wiremock::matchers::{body_json, body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const FIXTURE_ALI_METADATA: &str = include_str!("fixtures/yggdrasil_ali_metadata.json");
const FIXTURE_AUTH_SINGLE: &str = include_str!("fixtures/yggdrasil_authenticate_single.json");
const FIXTURE_AUTH_MULTI: &str = include_str!("fixtures/yggdrasil_authenticate_multi.json");
const FIXTURE_REFRESH_BOUND: &str = include_str!("fixtures/yggdrasil_refresh_bound.json");
const FIXTURE_ERROR_FORBIDDEN: &str = include_str!("fixtures/yggdrasil_error_forbidden.json");

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn initializes_yggdrasil_client_and_default_agent() {
    let client = YggdrasilClient::new(reqwest::Client::new(), "https://example.com/api/yggdrasil");
    assert_eq!(client.api_url(), "https://example.com/api/yggdrasil");
    assert!(client.prefetched_metadata().is_none());

    let agent = YggdrasilAgent::default();
    assert_eq!(agent.name, "Minecraft");
    assert_eq!(agent.version, 1);
}

#[tokio::test]
async fn ali_discovery_follows_relative_location_and_encodes_raw_json() -> TestResult {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(ALI_LOCATION_HEADER, "/api/yggdrasil/")
                .set_body_string("<html>homepage</html>"),
        )
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/yggdrasil/"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(FIXTURE_ALI_METADATA.as_bytes().to_vec(), "application/json"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let http = reqwest::Client::new();
    let metadata = discover_metadata(&http, &server.uri()).await?;

    assert_eq!(metadata.api_url, format!("{}/api/yggdrasil/", server.uri()));
    assert_eq!(metadata.raw_json, FIXTURE_ALI_METADATA);

    let decoded = STANDARD.decode(&metadata.prefetched_base64)?;
    assert_eq!(decoded, FIXTURE_ALI_METADATA.as_bytes());
    Ok(())
}

#[tokio::test]
async fn ali_discovery_follows_absolute_location_and_populates_client() -> TestResult {
    let entry_server = MockServer::start().await;
    let api_server = MockServer::start().await;

    let absolute_target = format!("{}/yggdrasil/", api_server.uri());

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(ALI_LOCATION_HEADER, absolute_target.as_str())
                .set_body_string("redirecting via ALI header"),
        )
        .expect(1)
        .mount(&entry_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/yggdrasil/"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(FIXTURE_ALI_METADATA.as_bytes().to_vec(), "application/json"),
        )
        .expect(1)
        .mount(&api_server)
        .await;

    let (client, metadata) =
        YggdrasilClient::discover(reqwest::Client::new(), &entry_server.uri()).await?;

    assert_eq!(client.api_url(), absolute_target);
    assert_eq!(metadata.api_url, absolute_target);
    assert_eq!(
        client.prefetched_metadata(),
        Some(metadata.prefetched_base64.as_str())
    );
    Ok(())
}

#[tokio::test]
async fn ali_discovery_rejects_redirect_loop_and_oversized_body() -> TestResult {
    let loop_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/a"))
        .respond_with(ResponseTemplate::new(200).insert_header(ALI_LOCATION_HEADER, "/b"))
        .mount(&loop_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/b"))
        .respond_with(ResponseTemplate::new(200).insert_header(ALI_LOCATION_HEADER, "/a"))
        .mount(&loop_server)
        .await;

    let http = reqwest::Client::new();
    let loop_err = discover_metadata(&http, &format!("{}/a", loop_server.uri())).await;
    assert!(matches!(loop_err, Err(AuthError::InvalidInput(_))));

    let size_server = MockServer::start().await;
    let oversized_body = vec![b' '; MAX_METADATA_BODY_BYTES + 16];
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(oversized_body, "application/json"))
        .mount(&size_server)
        .await;

    let size_err = discover_metadata(&http, &size_server.uri()).await;
    assert!(matches!(size_err, Err(AuthError::InvalidInput(_))));
    Ok(())
}

#[tokio::test]
async fn single_profile_authenticate_returns_authenticated_account() -> TestResult {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/yggdrasil/authserver/authenticate"))
        .and(body_json(json!({
            "agent": { "name": "Minecraft", "version": 1 },
            "username": "alex@example.invalid",
            "password": "mock-password-123",
            "clientToken": "00000000000000000000000000000001",
            "requestUser": true
        })))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(FIXTURE_AUTH_SINGLE.as_bytes().to_vec(), "application/json"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = YggdrasilClient::new(
        reqwest::Client::new(),
        format!("{}/api/yggdrasil", server.uri()),
    )
    .with_prefetched_metadata("bW9jay1wcmVmZXRjaGVk");

    let outcome = client
        .authenticate(
            "alex@example.invalid",
            "mock-password-123",
            Some("00000000000000000000000000000001"),
        )
        .await?;

    let YggdrasilAuthOutcome::Authenticated(account) = outcome else {
        return Err("expected Authenticated outcome for single-profile response".into());
    };

    assert_eq!(account.profile.name, "Alex");
    assert_eq!(
        account.profile.id,
        Uuid::parse_str("11111111-1111-1111-1111-111111111111")?
    );
    assert_eq!(
        account.access_token.expose_secret(),
        "mock-yggdrasil-access-token-single"
    );
    assert_eq!(account.client_token, "00000000000000000000000000000001");
    assert_eq!(
        account.prefetched_metadata.as_deref(),
        Some("bW9jay1wcmVmZXRjaGVk")
    );

    let debug_output = format!("{account:?}");
    assert!(!debug_output.contains("mock-yggdrasil-access-token-single"));
    assert!(debug_output.contains("[REDACTED]"));
    Ok(())
}

#[tokio::test]
async fn multi_profile_authenticate_and_select_profile_binding() -> TestResult {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/authserver/authenticate"))
        .and(body_partial_json(json!({
            "username": "multi@example.invalid",
            "requestUser": true
        })))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(FIXTURE_AUTH_MULTI.as_bytes().to_vec(), "application/json"),
        )
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/authserver/refresh"))
        .and(body_json(json!({
            "accessToken": "mock-yggdrasil-unbound-access-token",
            "clientToken": "00000000000000000000000000000002",
            "selectedProfile": {
                "id": "33333333333333333333333333333333",
                "name": "ExplorerTwo"
            },
            "requestUser": true
        })))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            FIXTURE_REFRESH_BOUND.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;

    let client = YggdrasilClient::new(reqwest::Client::new(), server.uri())
        .with_prefetched_metadata("cHJlZmV0Y2hlZA==");

    let outcome = client
        .authenticate(
            "multi@example.invalid",
            "mock-password-456",
            Some("00000000000000000000000000000002"),
        )
        .await?;

    let YggdrasilAuthOutcome::NeedsProfileSelection(pending) = outcome else {
        return Err("expected NeedsProfileSelection outcome".into());
    };

    assert_eq!(pending.available_profiles.len(), 2);
    assert_eq!(pending.available_profiles[0].name, "BuilderOne");
    assert_eq!(pending.available_profiles[1].name, "ExplorerTwo");

    // Reject selecting a profile that is not in available_profiles.
    let unknown_id = Uuid::parse_str("99999999-9999-9999-9999-999999999999")?;
    let invalid = pending
        .clone()
        .select_profile(client.client(), unknown_id)
        .await;
    assert!(matches!(invalid, Err(AuthError::InvalidInput(_))));

    // Bind the second profile via /authserver/refresh.
    let chosen_id = Uuid::parse_str("33333333-3333-3333-3333-333333333333")?;
    let account = pending.select_profile(client.client(), chosen_id).await?;

    assert_eq!(account.profile.id, chosen_id);
    assert_eq!(account.profile.name, "ExplorerTwo");
    assert_eq!(
        account.access_token.expose_secret(),
        "mock-yggdrasil-refreshed-access-token"
    );
    assert_eq!(
        account.prefetched_metadata.as_deref(),
        Some("cHJlZmV0Y2hlZA==")
    );
    Ok(())
}

#[tokio::test]
async fn refresh_validate_and_signout_lifecycle() -> TestResult {
    let server = MockServer::start().await;

    // Refresh on an already-bound account MUST NOT send selectedProfile.
    Mock::given(method("POST"))
        .and(path("/authserver/refresh"))
        .and(body_json(json!({
            "accessToken": "mock-old-token",
            "clientToken": "00000000000000000000000000000002",
            "requestUser": true
        })))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            FIXTURE_REFRESH_BOUND.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;

    // Validate returns 204 for valid token, 403 for expired token.
    Mock::given(method("POST"))
        .and(path("/authserver/validate"))
        .and(body_json(json!({
            "accessToken": "mock-yggdrasil-refreshed-access-token",
            "clientToken": "00000000000000000000000000000002"
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/authserver/validate"))
        .and(body_json(json!({
            "accessToken": "mock-expired-token"
        })))
        .respond_with(ResponseTemplate::new(403).set_body_raw(
            FIXTURE_ERROR_FORBIDDEN.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;

    // Signout returns 204 on success.
    Mock::given(method("POST"))
        .and(path("/authserver/signout"))
        .and(body_json(json!({
            "username": "player@example.invalid",
            "password": "mock-password-789"
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let client = YggdrasilClient::new(reqwest::Client::new(), server.uri());
    let existing = YggdrasilAccount {
        api_url: server.uri(),
        profile: Profile {
            id: Uuid::parse_str("33333333-3333-3333-3333-333333333333")?,
            name: "ExplorerTwo".to_owned(),
            skin: None,
        },
        access_token: SecretToken::new("mock-old-token"),
        client_token: "00000000000000000000000000000002".to_owned(),
        prefetched_metadata: Some("cHJlZmV0Y2hlZA==".to_owned()),
    };

    let renewed = client.refresh(&existing).await?;
    assert_eq!(
        renewed.access_token.expose_secret(),
        "mock-yggdrasil-refreshed-access-token"
    );
    assert_eq!(
        renewed.prefetched_metadata.as_deref(),
        Some("cHJlZmV0Y2hlZA==")
    );

    assert!(
        client
            .validate(&renewed.access_token, Some(&renewed.client_token))
            .await?
    );
    assert!(
        !client
            .validate(&SecretToken::new("mock-expired-token"), None)
            .await?
    );

    client
        .signout("player@example.invalid", "mock-password-789")
        .await?;
    Ok(())
}

#[tokio::test]
async fn server_error_mapping_and_secret_redaction() -> TestResult {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/authserver/authenticate"))
        .respond_with(ResponseTemplate::new(403).set_body_raw(
            FIXTURE_ERROR_FORBIDDEN.as_bytes().to_vec(),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/authserver/signout"))
        .respond_with(ResponseTemplate::new(502).set_body_string("Bad Gateway"))
        .expect(1)
        .mount(&server)
        .await;

    let client = YggdrasilClient::new(reqwest::Client::new(), server.uri());

    let err = client
        .authenticate("user@example.invalid", "super-secret-pass", None)
        .await;
    match err {
        Err(AuthError::Yggdrasil { error, message }) => {
            assert_eq!(error, "ForbiddenOperationException");
            assert_eq!(
                message,
                "Invalid credentials. Invalid username or password."
            );
            assert!(!message.contains("super-secret-pass"));
        }
        other => return Err(format!("expected AuthError::Yggdrasil, got {other:?}").into()),
    }

    let status_err = client
        .signout("user@example.invalid", "super-secret-pass")
        .await;
    match status_err {
        Err(AuthError::UnexpectedStatus { status, body }) => {
            assert_eq!(status, 502);
            assert!(body.contains("Bad Gateway"));
            assert!(!body.contains("super-secret-pass"));
        }
        other => {
            return Err(format!("expected AuthError::UnexpectedStatus, got {other:?}").into());
        }
    }

    // Verify request DTO Debug implementations never leak passwords.
    let auth_req = AuthenticateRequest {
        agent: YggdrasilAgent::default(),
        username: "user@example.invalid".to_owned(),
        password: SecretToken::new("do-not-leak-me"),
        client_token: None,
        request_user: true,
    };
    let signout_req = SignoutRequest {
        username: "user@example.invalid".to_owned(),
        password: SecretToken::new("do-not-leak-me-either"),
    };
    assert!(!format!("{auth_req:?}").contains("do-not-leak-me"));
    assert!(!format!("{signout_req:?}").contains("do-not-leak-me-either"));
    Ok(())
}
