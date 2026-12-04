#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// What kind of secret an entry holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    #[default]
    Token,
    ApiKey,
    PrivateKey,
    Password,
    File,
}

impl Kind {
    pub const ALL: [Kind; 5] = [
        Kind::Token,
        Kind::ApiKey,
        Kind::PrivateKey,
        Kind::Password,
        Kind::File,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Token => "token",
            Kind::ApiKey => "api_key",
            Kind::PrivateKey => "private_key",
            Kind::Password => "password",
            Kind::File => "file",
        }
    }

    pub fn parse(s: &str) -> Kind {
        Kind::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .unwrap_or_default()
    }

    /// (Thai, English) label.
    pub fn label(self) -> (&'static str, &'static str) {
        match self {
            Kind::Token => ("โทเคน", "Token"),
            Kind::ApiKey => ("API key", "API key"),
            Kind::PrivateKey => ("คีย์ส่วนตัว", "Private key"),
            Kind::Password => ("รหัสผ่าน", "Password"),
            Kind::File => ("ไฟล์", "File"),
        }
    }
}

/// The descriptive details of a key. Never contains the secret value.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, zeroize::Zeroize)]
#[serde(default)]
pub struct EntryMeta {
    pub name: String,
    #[zeroize(skip)]
    pub kind: Kind,
    pub service: String,
    /// Where it is set, e.g. `owner/repo → secret NPM_TOKEN`.
    pub used_in: String,
    pub request_url: String,
    pub manage_url: String,
    pub scopes: String,
    /// `YYYY-MM-DD`, or empty for no expiry.
    pub expires_at: String,
    pub notes: String,
    /// Comma-separated.
    pub tags: String,
}

impl EntryMeta {
    pub fn tag_list(&self) -> impl Iterator<Item = &str> {
        self.tags
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
    }

    /// Case-insensitive match against every descriptive field.
    pub fn matches(&self, query: &str) -> bool {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return true;
        }
        [
            &self.name,
            &self.service,
            &self.used_in,
            &self.scopes,
            &self.notes,
            &self.tags,
            &self.request_url,
            &self.manage_url,
        ]
        .iter()
        .any(|f| f.to_lowercase().contains(&q))
    }
}

/// One row as shown in the list. Holds no secret material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: i64,
    pub meta: EntryMeta,
    pub has_secret: bool,
    pub attachment_count: i64,
    /// Unix seconds.
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentInfo {
    pub id: i64,
    pub entry_id: i64,
    pub name: String,
    pub size: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub auto_lock_minutes: u32,
    pub clipboard_seconds: u32,
    /// Thai UI (true) or English (false).
    pub thai: bool,
    /// Look for a new release when the app starts. Off by default: the app stays offline
    /// unless asked.
    pub check_updates: bool,
    /// Short sound cues for copy, unlock, lock, save and delete.
    pub sounds: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            auto_lock_minutes: 5,
            clipboard_seconds: 30,
            thai: true,
            check_updates: false,
            sounds: true,
        }
    }
}
