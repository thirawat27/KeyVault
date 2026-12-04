//! Well-known services: where to get and manage their keys, and how their keys start.
//! Used to fill in a new key's details from the service name or the pasted value, so
//! fewer fields are typed by hand. Everything here is public information; nothing is sent
//! anywhere.
#![forbid(unsafe_code)]

use crate::model::Kind;

#[derive(Debug, PartialEq, Eq)]
pub struct Preset {
    pub service: &'static str,
    pub kind: Kind,
    /// A suggested entry name, such as `GITHUB_TOKEN`.
    pub name: &'static str,
    pub request_url: &'static str,
    pub manage_url: &'static str,
    /// How this service's keys begin, for recognising a pasted value.
    pub prefixes: &'static [&'static str],
}

const fn p(
    service: &'static str,
    kind: Kind,
    name: &'static str,
    request_url: &'static str,
    manage_url: &'static str,
    prefixes: &'static [&'static str],
) -> Preset {
    Preset {
        service,
        kind,
        name,
        request_url,
        manage_url,
        prefixes,
    }
}

/// Sorted by service name for the picker.
pub const PRESETS: &[Preset] = &[
    p(
        "Anthropic",
        Kind::ApiKey,
        "ANTHROPIC_API_KEY",
        "https://console.anthropic.com/settings/keys",
        "https://console.anthropic.com/settings/keys",
        &["sk-ant-"],
    ),
    p(
        "AWS",
        Kind::ApiKey,
        "AWS_ACCESS_KEY_ID",
        "https://console.aws.amazon.com/iam/home#/security_credentials",
        "https://console.aws.amazon.com/iam/home#/security_credentials",
        &["AKIA", "ASIA"],
    ),
    p(
        "Cloudflare",
        Kind::Token,
        "CLOUDFLARE_API_TOKEN",
        "https://dash.cloudflare.com/profile/api-tokens",
        "https://dash.cloudflare.com/profile/api-tokens",
        &[],
    ),
    p(
        "crates.io",
        Kind::Token,
        "CARGO_REGISTRY_TOKEN",
        "https://crates.io/settings/tokens/new",
        "https://crates.io/settings/tokens",
        &["cio"],
    ),
    p(
        "DigitalOcean",
        Kind::Token,
        "DIGITALOCEAN_TOKEN",
        "https://cloud.digitalocean.com/account/api/tokens",
        "https://cloud.digitalocean.com/account/api/tokens",
        &["dop_v1_"],
    ),
    p(
        "Docker Hub",
        Kind::Token,
        "DOCKERHUB_TOKEN",
        "https://app.docker.com/settings/personal-access-tokens",
        "https://app.docker.com/settings/personal-access-tokens",
        &["dckr_pat_"],
    ),
    p(
        "GitHub",
        Kind::Token,
        "GITHUB_TOKEN",
        "https://github.com/settings/tokens/new",
        "https://github.com/settings/tokens",
        &["github_pat_", "ghp_", "gho_", "ghu_", "ghs_"],
    ),
    p(
        "GitLab",
        Kind::Token,
        "GITLAB_TOKEN",
        "https://gitlab.com/-/user_settings/personal_access_tokens",
        "https://gitlab.com/-/user_settings/personal_access_tokens",
        &["glpat-"],
    ),
    p(
        "Google AI Studio",
        Kind::ApiKey,
        "GEMINI_API_KEY",
        "https://aistudio.google.com/app/apikey",
        "https://aistudio.google.com/app/apikey",
        &["AIza"],
    ),
    p(
        "GPG",
        Kind::PrivateKey,
        "GPG_PRIVATE_KEY",
        "",
        "",
        &["-----BEGIN PGP PRIVATE KEY"],
    ),
    p(
        "Hugging Face",
        Kind::Token,
        "HF_TOKEN",
        "https://huggingface.co/settings/tokens",
        "https://huggingface.co/settings/tokens",
        &["hf_"],
    ),
    p(
        "npm",
        Kind::Token,
        "NPM_TOKEN",
        "https://www.npmjs.com/settings/~/tokens",
        "https://www.npmjs.com/settings/~/tokens",
        &["npm_"],
    ),
    p(
        "OpenAI",
        Kind::ApiKey,
        "OPENAI_API_KEY",
        "https://platform.openai.com/api-keys",
        "https://platform.openai.com/api-keys",
        &["sk-proj-", "sk-"],
    ),
    p(
        "PyPI",
        Kind::Token,
        "PYPI_API_TOKEN",
        "https://pypi.org/manage/account/token/",
        "https://pypi.org/manage/account/",
        &["pypi-"],
    ),
    p(
        "Slack",
        Kind::Token,
        "SLACK_BOT_TOKEN",
        "https://api.slack.com/apps",
        "https://api.slack.com/apps",
        &["xoxb-", "xoxp-", "xapp-"],
    ),
    p(
        "SSH",
        Kind::PrivateKey,
        "SSH_PRIVATE_KEY",
        "",
        "",
        &["-----BEGIN OPENSSH PRIVATE KEY"],
    ),
    p(
        "Stripe",
        Kind::ApiKey,
        "STRIPE_SECRET_KEY",
        "https://dashboard.stripe.com/apikeys",
        "https://dashboard.stripe.com/apikeys",
        &["sk_live_", "sk_test_", "rk_live_", "rk_test_"],
    ),
    p(
        "Supabase",
        Kind::Token,
        "SUPABASE_ACCESS_TOKEN",
        "https://supabase.com/dashboard/account/tokens",
        "https://supabase.com/dashboard/account/tokens",
        &["sbp_"],
    ),
    p(
        "Vercel",
        Kind::Token,
        "VERCEL_TOKEN",
        "https://vercel.com/account/tokens",
        "https://vercel.com/account/tokens",
        &[],
    ),
];

/// The preset for a service name, ignoring case and surrounding spaces.
pub fn find(service: &str) -> Option<&'static Preset> {
    let s = service.trim();
    PRESETS.iter().find(|p| p.service.eq_ignore_ascii_case(s))
}

/// What a pasted value looks like.
#[derive(Debug, PartialEq, Eq)]
pub enum Guess {
    /// A known service's key.
    Service(&'static Preset),
    /// Some other PEM private key.
    PrivateKey,
}

/// Recognise a value by how it starts. The longest matching prefix wins, so `sk-ant-`
/// (Anthropic) beats `sk-` (OpenAI). The value is only compared in memory.
pub fn guess(value: &str) -> Option<Guess> {
    let v = value.trim_start();
    let best = PRESETS
        .iter()
        .flat_map(|p| p.prefixes.iter().map(move |pre| (p, *pre)))
        .filter(|(_, pre)| v.starts_with(pre))
        .max_by_key(|(_, pre)| pre.len());
    match best {
        Some((p, _)) => Some(Guess::Service(p)),
        None if v.starts_with("-----BEGIN") && v.contains("PRIVATE KEY") => Some(Guess::PrivateKey),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_are_sorted_unique_and_https() {
        for w in PRESETS.windows(2) {
            assert!(
                w[0].service.to_lowercase() < w[1].service.to_lowercase(),
                "{} / {}",
                w[0].service,
                w[1].service
            );
        }
        for p in PRESETS {
            for u in [p.request_url, p.manage_url] {
                assert!(u.is_empty() || u.starts_with("https://"), "{u}");
            }
        }
    }

    #[test]
    fn longest_prefix_wins() {
        let name = |v: &str| match guess(v) {
            Some(Guess::Service(p)) => p.service,
            Some(Guess::PrivateKey) => "pem",
            None => "",
        };
        assert_eq!(name("sk-ant-api03-xxxx"), "Anthropic");
        assert_eq!(name("sk-proj-xxxx"), "OpenAI");
        assert_eq!(name("sk_test_xxxx"), "Stripe");
        assert_eq!(name("ghp_xxxx"), "GitHub");
        assert_eq!(name("  github_pat_xxxx"), "GitHub");
        assert_eq!(name("-----BEGIN OPENSSH PRIVATE KEY-----"), "SSH");
        assert_eq!(name("-----BEGIN RSA PRIVATE KEY-----"), "pem");
        assert_eq!(name("hello"), "");
    }

    #[test]
    fn find_ignores_case() {
        assert_eq!(find(" github ").map(|p| p.name), Some("GITHUB_TOKEN"));
        assert!(find("unknown").is_none());
    }
}
