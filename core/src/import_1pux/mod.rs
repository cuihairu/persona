//! 1Password 1PUX export parsing and import planning.
//!
//! A `.1pux` file is an unencrypted ZIP archive containing `export.attributes`
//! (metadata) and `export.data` (accounts → vaults → items). This module parses
//! that container into a typed snapshot ([`OnePasswordExport`]) and turns it
//! into an [`ImportPlan`] — a pure, side-effect-free mapping that the CLI (and
//! later the desktop app) can preview, confirm, and apply.
//!
//! Mapping policy: every 1Password vault becomes one persona identity; only
//! categories with a clean persona equivalent are imported, including typed
//! cards, servers and template-backed items. Unsupported content
//! is reported as skipped instead of being forced into a lossy shape.
//!
//! # Module layout
//!
//! Types (the 1PUX schema, `OnePasswordExport`, the plan types, `ItemShell`,
//! `TotpParams`) live in this hub — their private fields need to be shared with
//! the three submodules and the tests; function bodies are split into
//! submodules by domain.

pub use crate::import_plan::{ImportPlan, PlannedCredential, PlannedIdentity, SkippedItem};

use serde::Deserialize;

mod container;
mod fields;
mod plan;

pub use container::parse_1pux;
pub(crate) use fields::parse_totp_value;
pub use plan::plan_import;

#[cfg(test)]
use fields::parse_otpauth_uri;

#[cfg(test)]
mod tests;
// ---------------------------------------------------------------------------
// 1PUX schema (lenient: unknown fields ignored, everything optional-ish)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExportAttributes {
    version: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
struct ExportData {
    #[serde(default)]
    accounts: Vec<Account>,
}

#[derive(Debug, Clone, Deserialize)]
struct Account {
    #[serde(default)]
    vaults: Vec<Vault>,
}

#[derive(Debug, Clone, Deserialize)]
struct Vault {
    attrs: VaultAttrs,
    #[serde(default)]
    items: Vec<Item>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultAttrs {
    uuid: String,
    name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    uuid: String,
    #[serde(default)]
    fav_index: Option<i64>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    category_uuid: Option<String>,
    #[serde(default)]
    overview: Overview,
    #[serde(default)]
    details: ItemDetails,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Overview {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    urls: Vec<UrlEntry>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UrlEntry {
    #[serde(default)]
    href: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ItemDetails {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    login_fields: Vec<LoginField>,
    #[serde(default)]
    notes_plain: Option<String>,
    #[serde(default)]
    sections: Vec<Section>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginField {
    #[serde(rename = "type")]
    #[serde(default)]
    field_type: Option<String>,
    #[serde(default)]
    designation: Option<String>,
    #[serde(default)]
    value: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Section {
    #[serde(default)]
    fields: Vec<SectionField>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SectionField {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    value: Option<FieldValue>,
}

/// Section field values are either plain strings or concealed objects.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum FieldValue {
    Concealed {
        concealed: String,
    },
    Plain(String),
    #[allow(dead_code)] // keeps untagged deserialization from failing on numeric values
    Number(f64),
    // 1PUX also wraps strings, credit card numbers, months and menu choices.
    Tagged(serde_json::Value),
}

impl FieldValue {
    fn as_str(&self) -> &str {
        match self {
            FieldValue::Concealed { concealed } => concealed,
            FieldValue::Plain(s) => s,
            FieldValue::Number(_) => "",
            FieldValue::Tagged(value) => value
                .as_object()
                .and_then(|o| o.values().next())
                .and_then(|v| v.as_str())
                .unwrap_or(""),
        }
    }
}

/// A parsed 1PUX archive: the account/vault/item tree.
///
/// Format attributes (including the version check) are validated during
/// [`parse_1pux`] and not retained.
#[derive(Debug, Clone)]
pub struct OnePasswordExport {
    accounts: Vec<Account>,
}

/// Common presentation fields shared by every mapped credential.
#[derive(Clone)]
struct ItemShell {
    vault_uuid: String,
    name: String,
    url: Option<String>,
    username: Option<String>,
    notes: Option<String>,
    tags: Vec<String>,
    is_favorite: bool,
    /// Secondary URLs beyond the first one, joined with newlines.
    alt_urls: Option<String>,
}

#[derive(Debug)]
pub(crate) struct TotpParams {
    secret_key: Option<String>,
    issuer: Option<String>,
    account_name: Option<String>,
    algorithm: Option<String>,
    digits: Option<u8>,
    period: Option<u32>,
    /// Some(true) = HOTP (counter-based, RFC 4226); None/false = TOTP.
    hotp: Option<bool>,
    /// The `counter` parameter of an otpauth://hotp/ URI, stored as the default
    /// starting point.
    counter: Option<u64>,
}
