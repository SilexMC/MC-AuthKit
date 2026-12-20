//! Minimal CLI example demonstrating synchronous offline authentication.

use mc_authkit::offline;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let username = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "Steve".to_owned());
    let account = offline::authenticate(username)?;
    println!("username={} uuid={}", account.username, account.uuid);
    Ok(())
}
