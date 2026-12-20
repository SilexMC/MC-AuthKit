//! Compile-time API contract checks for `Send + Sync + 'static` bounds, `Send` futures,
//! and ergonomic public re-exports across all feature combinations.

#[cfg(any(feature = "microsoft", feature = "yggdrasil"))]
use std::future::Future;

use mc_authkit::{
    Account, AuthError, MicrosoftAccount, OfflineAccount, Profile, SecretToken, Skin,
    XstsErrorCode, YggdrasilAccount,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

#[cfg(any(feature = "microsoft", feature = "yggdrasil"))]
fn assert_send_future<F: Future + Send>(_: F) {}

#[test]
fn core_types_are_send_sync_static() {
    assert_send_sync_static::<Account>();
    assert_send_sync_static::<OfflineAccount>();
    assert_send_sync_static::<MicrosoftAccount>();
    assert_send_sync_static::<YggdrasilAccount>();
    assert_send_sync_static::<Profile>();
    assert_send_sync_static::<Skin>();
    assert_send_sync_static::<SecretToken>();
    assert_send_sync_static::<AuthError>();
    assert_send_sync_static::<XstsErrorCode>();
}

#[test]
fn account_from_conversions_work_for_all_variants() {
    let offline_id = mc_authkit::uuid::Uuid::nil();
    let offline = OfflineAccount {
        uuid: offline_id,
        username: "Steve".to_owned(),
    };
    let account: Account = offline.clone().into();
    assert_eq!(account, Account::Offline(offline));
    assert!(account.is_offline());
    assert!(account.profile().is_none());
    assert!(account.access_token().is_none());

    let profile = Profile {
        id: offline_id,
        name: "Alex".to_owned(),
        skin: None,
    };
    let now = mc_authkit::jiff::Timestamp::now();
    let expires_at = now
        .checked_add(mc_authkit::jiff::SignedDuration::from_secs(300))
        .unwrap_or(now);
    let microsoft = MicrosoftAccount {
        profile: profile.clone(),
        access_token: SecretToken::new("ms-token"),
        refresh_token: Some(SecretToken::new("ms-refresh")),
        expires_at,
        xuid: Some("12345".to_owned()),
    };
    assert!(!microsoft.is_expired_at(now));
    assert!(!microsoft.expires_within_at(now, std::time::Duration::from_secs(60)));
    assert!(microsoft.expires_within_at(now, std::time::Duration::from_secs(300)));
    assert!(microsoft.expires_within_at(now, std::time::Duration::MAX));
    assert!(microsoft.is_expired_at(expires_at));
    let account: Account = microsoft.clone().into();
    assert_eq!(account, Account::Microsoft(microsoft));
    assert!(!account.is_offline());
    assert_eq!(account.profile(), Some(&profile));
    assert!(account.access_token().is_some());

    let yggdrasil = YggdrasilAccount {
        api_url: "https://example.com/api/yggdrasil".to_owned(),
        profile: profile.clone(),
        access_token: SecretToken::new("ygg-token"),
        client_token: "client-token".to_owned(),
        prefetched_metadata: None,
    };
    let account: Account = yggdrasil.clone().into();
    assert_eq!(account, Account::Yggdrasil(yggdrasil));
    assert!(!account.is_offline());
    assert_eq!(account.profile(), Some(&profile));
    assert!(account.access_token().is_some());
}

#[cfg(feature = "microsoft")]
#[test]
fn microsoft_types_and_futures_are_send() {
    use mc_authkit::microsoft::{
        AuthCodeChallenge, DeviceCodePrompt, Endpoints, MicrosoftAuth, MicrosoftAuthConfig,
        MicrosoftAuthStep, MicrosoftOAuthToken, MinecraftAccessToken, RpsTicketPrefix, XblToken,
        XstsToken,
    };

    assert_send_sync_static::<MicrosoftAuth>();
    assert_send_sync_static::<MicrosoftAuthConfig>();
    assert_send_sync_static::<RpsTicketPrefix>();
    assert_send_sync_static::<Endpoints>();
    assert_send_sync_static::<MicrosoftAuthStep>();
    assert_send_sync_static::<DeviceCodePrompt>();
    assert_send_sync_static::<AuthCodeChallenge>();
    assert_send_sync_static::<MicrosoftOAuthToken>();
    assert_send_sync_static::<XblToken>();
    assert_send_sync_static::<XstsToken>();
    assert_send_sync_static::<MinecraftAccessToken>();

    // Compile-time check that every Microsoft async operation yields a `Send` future
    // compatible with `tokio::spawn` and multi-threaded UI background executors.
    fn _assert_microsoft_oauth_futures(
        auth: MicrosoftAuth,
        prompt: DeviceCodePrompt,
        challenge: AuthCodeChallenge,
        token: SecretToken,
        account: MicrosoftAccount,
    ) {
        assert_send_future(async move {
            let _ = auth.request_device_code().await;
            let _ = auth.poll_device_code(&prompt).await;
            let _ = auth.exchange_auth_code(&challenge, "code", "state").await;
            let _ = auth.refresh_oauth_token(&token).await;
            let _ = auth
                .refresh_account(&account, |_step: MicrosoftAuthStep| {})
                .await;
        });
    }

    fn _assert_microsoft_chain_futures(
        auth: MicrosoftAuth,
        token: SecretToken,
        oauth: MicrosoftOAuthToken,
        xbl: XblToken,
        xsts: XstsToken,
    ) {
        assert_send_future(async move {
            let _ = auth.exchange_xbl(&token).await;
            let _ = auth.exchange_xsts(&xbl).await;
            let _ = auth.exchange_minecraft_token(&xsts).await;
            let _ = auth.check_ownership(&token).await;
            let _ = auth.fetch_profile(&token).await;
            let _ = auth
                .complete_with_oauth_token(&oauth, |_step: MicrosoftAuthStep| {})
                .await;
        });
    }

    let _ = _assert_microsoft_oauth_futures;
    let _ = _assert_microsoft_chain_futures;
}

#[cfg(feature = "loopback-server")]
#[test]
fn loopback_types_and_futures_are_send() {
    use std::time::Duration;

    use mc_authkit::microsoft::{LoopbackCallback, LoopbackServer};

    assert_send_sync_static::<LoopbackServer>();
    assert_send_sync_static::<LoopbackCallback>();

    fn _assert_loopback_futures() {
        assert_send_future(async {
            if let Ok(server) = LoopbackServer::bind(0, "/callback").await {
                let _ = server.wait_for_callback(Duration::from_secs(1)).await;
            }
        });
    }

    let _ = _assert_loopback_futures;
}

#[cfg(feature = "yggdrasil")]
#[test]
fn yggdrasil_types_and_futures_are_send() {
    use mc_authkit::yggdrasil::{
        AliServerMetadata, PendingProfileSelection, YggdrasilAuthOutcome, YggdrasilClient,
    };

    assert_send_sync_static::<YggdrasilClient>();
    assert_send_sync_static::<YggdrasilAuthOutcome>();
    assert_send_sync_static::<PendingProfileSelection>();
    assert_send_sync_static::<AliServerMetadata>();

    fn _assert_yggdrasil_futures(
        http: mc_authkit::reqwest::Client,
        client: YggdrasilClient,
        account: YggdrasilAccount,
        pending: PendingProfileSelection,
        token: SecretToken,
        profile_id: mc_authkit::uuid::Uuid,
    ) {
        assert_send_future(async move {
            let _ = YggdrasilClient::discover(http.clone(), "https://example.com").await;
            let _ =
                mc_authkit::yggdrasil::ali::discover_metadata(&http, "https://example.com").await;
            let _ = client.authenticate("user", "pass", None).await;
            let _ = client.refresh(&account).await;
            let _ = client.validate(&token, None).await;
            let _ = client.signout("user", "pass").await;
            let _ = pending.select_profile(&http, profile_id).await;
        });
    }

    let _ = _assert_yggdrasil_futures;
}
