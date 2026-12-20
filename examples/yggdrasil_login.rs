//! Interactive / environment-driven CLI example for Yggdrasil / authlib-injector login.
//!
//! Environment variables (all optional; missing values are prompted interactively):
//! - `YGGDRASIL_URL`: Server URL or domain (defaults to `https://littleskin.cn/api/yggdrasil`)
//! - `YGGDRASIL_USERNAME`: Account email or username
//! - `YGGDRASIL_PASSWORD`: Account password
//! - `YGGDRASIL_CLIENT_TOKEN`: Optional client token to reuse across sessions
//! - `YGGDRASIL_PROFILE_INDEX`: Optional 1-based index when an account has multiple profiles

use std::io::{self, Write};

use mc_authkit::yggdrasil::{YggdrasilAuthOutcome, YggdrasilClient};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server_url = std::env::var("YGGDRASIL_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| std::env::args().nth(1))
        .unwrap_or_else(|| "https://littleskin.cn/api/yggdrasil".to_owned());

    println!("Discovering authlib-injector metadata from: {server_url}");
    let (client, metadata) = YggdrasilClient::discover(reqwest::Client::new(), &server_url).await?;
    println!("Resolved canonical API URL: {}", metadata.api_url);
    println!(
        "Encoded prefetched metadata: {} bytes (Base64)",
        metadata.prefetched_base64.len()
    );

    let username = env_or_prompt("YGGDRASIL_USERNAME", "Yggdrasil username/email: ")?;
    let password = env_or_prompt("YGGDRASIL_PASSWORD", "Yggdrasil password: ")?;
    let client_token = std::env::var("YGGDRASIL_CLIENT_TOKEN")
        .ok()
        .filter(|value| !value.trim().is_empty());

    let account = match client
        .authenticate(&username, &password, client_token.as_deref())
        .await?
    {
        YggdrasilAuthOutcome::Authenticated(account) => account,
        YggdrasilAuthOutcome::NeedsProfileSelection(pending) => {
            println!("Multiple profiles available:");
            for (index, profile) in pending.available_profiles.iter().enumerate() {
                println!("  {}. {} ({})", index + 1, profile.name, profile.id);
            }

            let selection = env_or_prompt(
                "YGGDRASIL_PROFILE_INDEX",
                "Select profile number (1-based): ",
            )?;
            let one_based: usize = selection.trim().parse()?;
            let chosen_id = pending
                .available_profiles
                .get(one_based.saturating_sub(1))
                .map(|profile| profile.id)
                .ok_or("selected profile index is out of range")?;

            pending.select_profile(client.client(), chosen_id).await?
        }
    };

    let valid = client
        .validate(&account.access_token, Some(&account.client_token))
        .await?;

    println!("Authenticated successfully!");
    println!("  Profile: {}", account.profile.name);
    println!("  UUID: {}", account.profile.id);
    println!("  API URL: {}", account.api_url);
    println!("  Client Token: {}", account.client_token);
    println!("  Token Validated: {valid}");
    println!("  Debug Summary (redacted): {account:?}");
    Ok(())
}

fn env_or_prompt(env_name: &str, prompt: &str) -> Result<String, Box<dyn std::error::Error>> {
    if let Ok(value) = std::env::var(env_name)
        && !value.is_empty()
    {
        return Ok(value);
    }

    print!("{prompt}");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input.trim_end_matches(&['\r', '\n'][..]).to_owned())
}
