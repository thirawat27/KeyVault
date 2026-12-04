//! Build a throwaway demo vault for screenshots and manual testing.
//! Usage: cargo run --example demo_vault -- <path-to-new.db>
//! Master password of the demo vault: `demo-password-123`. All values are fake.

use keyvault::crypto::KdfParams;
use keyvault::dates;
use keyvault::seed::parse_details_json;
use keyvault::{EntryMeta, Kind, Vault};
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
    // A few more, so the list looks like real use. Every value is fake.
    let extra = [
        (
            "OPENAI_API_KEY",
            Kind::ApiKey,
            "OpenAI",
            "my-app → .env OPENAI_API_KEY",
            "https://platform.openai.com/api-keys",
            "Project: my-app",
            200,
            "ai, backend",
        ),
        (
            "STRIPE_SECRET_KEY",
            Kind::ApiKey,
            "Stripe",
            "shop-api → Fly.io secret STRIPE_SECRET_KEY",
            "https://dashboard.stripe.com/apikeys",
            "Restricted: charges, refunds",
            25,
            "payments, prod",
        ),
        (
            "CLOUDFLARE_API_TOKEN",
            Kind::Token,
            "Cloudflare",
            "infra repo → Actions secret CF_API_TOKEN",
            "https://dash.cloudflare.com/profile/api-tokens",
            "Zone:DNS:Edit",
            400,
            "dns, infra",
        ),
        (
            "deploy@prod SSH key",
            Kind::PrivateKey,
            "SSH",
            "~/.ssh/deploy_ed25519 on the build server",
            "",
            "",
            -1,
            "ssh, prod",
        ),
    ];
    for (name, kind, service, used_in, url, scopes, days, tags) in extra {
        let id = v.add_entry(
            &EntryMeta {
                name: name.into(),
                kind,
                service: service.into(),
                used_in: used_in.into(),
                request_url: url.into(),
                manage_url: url.into(),
                scopes: scopes.into(),
                expires_at: if days >= 0 {
                    dates::format_ymd(today + days)
                } else {
                    String::new()
                },
                notes: "Demo entry with a fake value.".into(),
                tags: tags.into(),
            },
            Some(&SecretString::from(format!("demo-fake-value-{name}"))),
        )?;
        if kind == Kind::PrivateKey {
            v.add_attachment(
                id,
                "deploy_ed25519",
                b"-----DEMO FAKE KEY FILE-----
",
            )?;
        }
    }
    println!("demo vault written to {path}");
    Ok(())
}
