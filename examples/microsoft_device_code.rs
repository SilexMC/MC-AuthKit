//! Interactive CLI example demonstrating Microsoft OAuth2 Device Code Flow.
//!
//! Run with your Azure App client ID:
//! `MC_AUTHKIT_CLIENT_ID=<your-client-id> cargo run --example microsoft_device_code`

use std::process::ExitCode;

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
                "Example (PowerShell): $env:MC_AUTHKIT_CLIENT_ID=\"<client-id>\"; cargo run --example microsoft_device_code"
            );
            return Err("missing MC_AUTHKIT_CLIENT_ID environment variable".into());
        }
    };

    let config = MicrosoftAuthConfig::new(client_id);
    let auth = MicrosoftAuth::new(reqwest::Client::new(), config);

    println!("Requesting Microsoft device code...");
    let prompt = auth.request_device_code().await?;

    println!();
    if let Some(message) = &prompt.message {
        println!("{message}");
    } else {
        println!(
            "Open {} and enter code: {}",
            prompt.verification_uri, prompt.user_code
        );
    }
    println!(
        "Waiting for sign-in (expires in {}s, polling every {}s)...",
        prompt.expires_in, prompt.interval
    );

    let oauth_token = auth.poll_device_code(&prompt).await?;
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
