//! Format-independent preview of an import into a Persona vault.

use std::collections::HashMap;

use crate::models::{CredentialData, CredentialType, SecurityLevel};

/// A Persona identity to create for a source vault or collection.
#[derive(Debug, Clone)]
pub struct PlannedIdentity {
    /// Source vault or collection identifier used to link planned credentials to this identity.
    pub vault_uuid: String,
    pub name: String,
    pub description: String,
}

/// A persona credential to create, with all fields the importer can fill.
#[derive(Debug, Clone)]
pub struct PlannedCredential {
    /// Owning source vault or collection identifier (links to [`PlannedIdentity::vault_uuid`]).
    pub vault_uuid: String,
    pub name: String,
    pub credential_type: CredentialType,
    pub security_level: SecurityLevel,
    pub credential_data: CredentialData,
    pub url: Option<String>,
    pub username: Option<String>,
    pub notes: Option<String>,
    pub tags: Vec<String>,
    pub metadata: HashMap<String, String>,
    pub is_favorite: bool,
}

/// An item that will not be imported, with a human-readable reason.
#[derive(Debug, Clone)]
pub struct SkippedItem {
    pub vault_name: String,
    pub title: String,
    pub category: String,
    pub reason: String,
}

/// The preview of an import, including the entries that could be mapped and those skipped.
#[derive(Debug, Clone, Default)]
pub struct ImportPlan {
    pub identities: Vec<PlannedIdentity>,
    pub credentials: Vec<PlannedCredential>,
    pub skipped: Vec<SkippedItem>,
}
