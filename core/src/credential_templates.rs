//! Template-backed credentials use a versioned envelope inside the encrypted
//! Raw payload. No new bincode discriminants or plaintext metadata are needed.
use crate::{BankCardData, CredentialData, ServerConfigData};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::LazyLock};

pub type Values = BTreeMap<String, String>;
const PREFIX: &[u8] = b"persona.template.v1\0";

#[derive(Deserialize)]
struct Field {
    key: String,
    kind: String,
    required: bool,
    #[serde(default, rename = "importAliases")]
    aliases: Vec<String>,
}

impl Field {
    fn secret(&self) -> bool {
        matches!(self.kind.as_str(), "secret" | "codes")
    }
}

static SCHEMA: LazyLock<BTreeMap<String, Vec<Field>>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("credential_templates.json"))
        .expect("valid template registry")
});

pub(crate) fn import_fields(
    category: &str,
) -> impl Iterator<Item = (&'static str, &'static [String])> {
    SCHEMA
        .get(category)
        .into_iter()
        .flatten()
        .map(|f| (f.key.as_str(), f.aliases.as_slice()))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Template {
    #[serde(default)]
    pub expires_at: Option<i64>,
    pub category: String,
    pub values: Values,
}

impl Template {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let value: Self = serde_json::from_slice(bytes.strip_prefix(PREFIX)?).ok()?;
        let fields = SCHEMA.get(&value.category)?;
        if matches!(value.category.as_str(), "BankCard" | "ServerConfig")
            || value
                .values
                .keys()
                .any(|k| !fields.iter().any(|f| &f.key == k))
        {
            return None;
        }
        Some(value)
    }

    pub fn public_values(&self) -> Values {
        SCHEMA[&self.category]
            .iter()
            .filter(|f| !f.secret())
            .filter_map(|f| self.values.get(&f.key).map(|v| (f.key.clone(), v.clone())))
            .collect()
    }

    pub fn secret(&self, key: &str) -> Option<&str> {
        SCHEMA
            .get(&self.category)?
            .iter()
            .find(|f| f.key == key && f.secret())?;
        self.values.get(key).map(String::as_str)
    }
}

/// An omitted secret on edit is unchanged. An explicit empty string clears
/// an optional secret. Never merge across categories or into a legacy blob.
pub fn build(
    category: &str,
    values: Values,
    old: Option<&CredentialData>,
) -> Result<CredentialData, String> {
    build_with_expiry(category, values, old, None)
}

pub fn build_with_expiry(
    category: &str,
    mut values: Values,
    old: Option<&CredentialData>,
    expires_at: Option<i64>,
) -> Result<CredentialData, String> {
    let fields = SCHEMA.get(category).ok_or("Unknown credential template")?;
    if values.keys().any(|k| !fields.iter().any(|f| &f.key == k)) {
        return Err("Unknown template field".into());
    }
    let mut additional_config = Default::default();
    if let Some(previous) = old {
        let prior = match (category, previous) {
            ("BankCard", CredentialData::BankCard(card)) => Values::from([
                ("card_number".into(), card.card_number.clone()),
                ("cvv".into(), card.cvv.clone()),
            ]),
            ("ServerConfig", CredentialData::ServerConfig(server)) => {
                additional_config = server.additional_config.clone();
                Values::from([(
                    "password".into(),
                    server.password.clone().unwrap_or_default(),
                )])
            }
            (_, CredentialData::Raw(raw)) => {
                Template::decode(raw)
                    .filter(|v| v.category == category)
                    .ok_or("Cannot replace another template or legacy data")?
                    .values
            }
            _ => return Err("Template type mismatch".into()),
        };
        for (k, v) in prior {
            if fields.iter().any(|f| f.key == k && f.secret()) {
                values.entry(k).or_insert(v);
            }
        }
    }
    for field in fields {
        let text = values.get(&field.key).map(String::as_str).unwrap_or("");
        if field.required && text.trim().is_empty() {
            return Err(format!("Missing field: {}", field.key));
        }
        if field.kind == "port" && !text.is_empty() && !matches!(text.parse::<u16>(), Ok(1..)) {
            return Err("Port must be between 1 and 65535".into());
        }
    }
    let get = |name: &str| values.get(name).cloned().unwrap_or_default();
    let opt = |name: &str| values.get(name).filter(|s| !s.is_empty()).cloned();
    Ok(match category {
        "BankCard" => CredentialData::BankCard(BankCardData {
            card_number: get("card_number"),
            cardholder_name: get("cardholder_name"),
            expiry_date: get("expiry_date"),
            cvv: get("cvv"),
            bank_name: get("bank_name"),
            card_type: get("card_type"),
        }),
        "ServerConfig" => CredentialData::ServerConfig(ServerConfigData {
            hostname: get("hostname"),
            ip_address: opt("ip_address"),
            port: get("port").parse().map_err(|_| "Invalid port")?,
            protocol: get("protocol"),
            username: get("username"),
            password: opt("password"),
            ssh_key_id: opt("ssh_key_id")
                .map(|id| id.parse())
                .transpose()
                .map_err(|_| "Invalid SSH key UUID")?,
            additional_config,
        }),
        _ => {
            let mut bytes = PREFIX.to_vec();
            serde_json::to_writer(
                &mut bytes,
                &Template {
                    category: category.into(),
                    values,
                    expires_at,
                },
            )
            .map_err(|e| e.to_string())?;
            CredentialData::Raw(bytes)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn template_roundtrip_masks_and_preserves_secrets() {
        for (category, fields) in SCHEMA.iter() {
            let values: Values = fields
                .iter()
                .filter(|f| f.key != "ssh_key_id")
                .map(|f| {
                    (
                        f.key.clone(),
                        if f.kind == "port" { "443" } else { "test" }.to_owned(),
                    )
                })
                .collect();
            let data = build(category, values.clone(), None).unwrap();
            let decoded = CredentialData::from_bytes(&data.to_bytes().unwrap()).unwrap();
            let mut public = values.clone();
            public.retain(|k, _| !fields.iter().any(|f| f.key == *k && f.secret()));
            if let CredentialData::Raw(raw) = &decoded {
                let template = Template::decode(raw).unwrap();
                assert_eq!(template.public_values(), public);
            }
            let edited = build(category, public, Some(&decoded)).unwrap();
            assert_eq!(edited.to_bytes().unwrap(), data.to_bytes().unwrap());
        }
        assert!(Template::decode(b"legacy").is_none());
        assert!(build("Database", Values::new(), None).is_err());
    }
}
