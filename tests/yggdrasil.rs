//! Integration tests for Yggdrasil / authlib-injector client construction and DTOs.

#![cfg(feature = "yggdrasil")]

use mc_authkit::yggdrasil::YggdrasilClient;
use mc_authkit::yggdrasil::models::YggdrasilAgent;

#[test]
fn initializes_yggdrasil_client_and_default_agent() {
    let client = YggdrasilClient::new(reqwest::Client::new(), "https://example.com/api/yggdrasil");
    assert_eq!(client.api_url(), "https://example.com/api/yggdrasil");

    let agent = YggdrasilAgent::default();
    assert_eq!(agent.name, "Minecraft");
    assert_eq!(agent.version, 1);
}
