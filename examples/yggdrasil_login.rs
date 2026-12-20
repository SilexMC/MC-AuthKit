//! Minimal CLI example demonstrating YggdrasilClient initialization.

use mc_authkit::yggdrasil::YggdrasilClient;

fn main() {
    let api_url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "https://littleskin.cn/api/yggdrasil".to_owned());
    let client = YggdrasilClient::new(reqwest::Client::new(), api_url);
    println!("configured YggdrasilClient for {}", client.api_url());
}
