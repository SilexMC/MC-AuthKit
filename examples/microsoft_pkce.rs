//! Interactive CLI example demonstrating Microsoft OAuth2 Authorization Code + PKCE
//! paired with the optional `loopback-server` feature.
//!
//! Run with your Azure App client ID:
//! `MC_AUTHKIT_CLIENT_ID=<your-client-id> cargo run --features loopback-server --example microsoft_pkce`
//!
//! Optionally set `MC_AUTHKIT_REDIRECT_PORT` (defaults to `0` for an ephemeral `127.0.0.1` port).

use std::process::ExitCode;
use std::time::Duration;

use mc_authkit::microsoft::loopback::LoopbackServer;
use mc_authkit::microsoft::{MicrosoftAuth, MicrosoftAuthConfig};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let client_id = match std::env::var("MC_AUTHKIT_CLIENT_ID") {
        Ok(value) if !value.trim().is_empty() => value,
        _ => {
            eprintln!(
                "Set MC_AUTHKIT_CLIENT_ID to your Azure App registration client ID before running."
            );
            eprintln!(
                "Example (PowerShell): $env:MC_AUTHKIT_CLIENT_ID=\"<client-id>\"; cargo run --features loopback-server --example microsoft_pkce"
            );
            return Err("missing MC_AUTHKIT_CLIENT_ID environment variable".into());
        }
    };

    let port: u16 = match std::env::var("MC_AUTHKIT_REDIRECT_PORT") {
        Ok(raw) if !raw.trim().is_empty() => raw.trim().parse()?,
        _ => 0,
    };

    let server = LoopbackServer::bind(port, "/callback").await?;
    let redirect_uri = server.redirect_uri();

    let config = MicrosoftAuthConfig::new(client_id).with_redirect_uri(redirect_uri.clone());
    let auth = MicrosoftAuth::new(reqwest::Client::new(), config);
    let challenge = auth.build_auth_code_challenge()?;

    println!("Listening for OAuth2 callback on {redirect_uri}");
    println!("Open the following URL in your browser to sign in:");
    println!();
    println!("{}", challenge.authorize_url);
    println!();
    println!("Waiting up to 5 minutes for callback...");

    let callback = server.wait_for_callback(Duration::from_secs(300)).await?;
    let oauth_token = auth
        .exchange_auth_code(&challenge, callback.code.expose_secret(), &callback.state)
        .await?;
    let account = auth
        .complete_with_oauth_token(&oauth_token, |step| {
            println!("Progress: {step:?}");
        })
        .await?;

    println!();
    println!("Signed in successfully!");
    println!("  Username:      {}", account.profile.name);
    println!("  UUID:          {}", account.profile.id);
    println!(
        "  XUID:          {}",
        account.xuid.as_deref().unwrap_or("<none>")
    );
    println!("  Expires at:    {}", account.expires_at);
    println!(
        "  Refresh token: {}",
        if account.refresh_token.is_some() {
            "present ([REDACTED])"
        } else {
            "absent"
        }
    );

    Ok(())
}
