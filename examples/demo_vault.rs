//! Build a throwaway demo vault for screenshots and manual testing.
//! Usage: cargo run --example demo_vault -- <path-to-new.db>
//! Master password of the demo vault: `demo-password-123`. All values are fake.

use keyvault::Vault;
use keyvault::crypto::KdfParams;
use keyvault::dates;
use keyvault::seed::parse_details_json;
use secrecy::SecretString;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: demo_vault <path-to-new.db>")?;
    if std::path::Path::new(&path).exists() {
        return Err("refusing to overwrite an existing file".into());
    }
    let mut v = Vault::open(path.as_ref())?;
    v.create(b"demo-password-123", KdfParams::DEFAULT)?;
    let mut items = parse_details_json(include_str!("keys-example.json"))?;
    let today = dates::today_days();
    items[0].expires_at = dates::format_ymd(today + 12); // expiring soon
    items[1].expires_at = dates::format_ymd(today - 3); // expired
    v.import_details(&items)?;
    for e in v.list_entries()?.iter().take(2) {
        v.set_secret(
            e.id,
            Some(&SecretString::from(format!("demo-fake-value-{}", e.id))),
        )?;
    }
    println!("demo vault written to {path}");
    Ok(())
}
