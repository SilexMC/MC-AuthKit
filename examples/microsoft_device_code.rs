//! Minimal CLI example demonstrating MicrosoftAuth configuration.

use mc_authkit::microsoft::{MicrosoftAuth, MicrosoftAuthConfig};

fn main() {
    let client_id =
        std::env::var("MC_AUTHKIT_CLIENT_ID").unwrap_or_else(|_| "your-azure-client-id".to_owned());
    let config = MicrosoftAuthConfig::new(client_id);
    let auth = MicrosoftAuth::new(reqwest::Client::new(), config);
    println!(
        "configured MicrosoftAuth for client_id={} (device code endpoint: {})",
        auth.config().client_id,
        auth.config().endpoints.device_code_url
    );
}
