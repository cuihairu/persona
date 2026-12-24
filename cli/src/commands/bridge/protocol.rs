use super::*;

/// Native Messaging host for the Persona browser extension.
///
/// Chrome Native Messaging uses 4-byte little-endian length prefix followed by a UTF-8 JSON payload.
/// This command implements a minimal "Bridge Protocol v1" so the extension can query status and
/// request autofill suggestions from the local vault.
#[derive(Args, Clone)]
pub struct BridgeArgs {
    /// Path to the Persona SQLite database file.
    ///
    /// If omitted, uses `PERSONA_DB_PATH` or `~/.persona/identities.db`.
    #[arg(long)]
    pub db_path: Option<PathBuf>,

    /// Approve a pending pairing request by code (prints result then exits).
    #[arg(long)]
    pub approve_code: Option<String>,

    /// Directory used to persist bridge pairing state.
    ///
    /// If omitted, uses `PERSONA_BRIDGE_STATE_DIR` or `~/.persona/bridge`.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Origin passed by the browser when launched as a native messaging host
    /// (e.g. `chrome-extension://<id>/`). Ignored; accepted so the host
    /// does not exit on the browser-supplied argument.
    #[arg(trailing_var_arg = true, hide = true)]
    pub browser_origin: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct BridgeRequest {
    #[serde(default)]
    pub(super) request_id: Option<String>,
    #[serde(rename = "type")]
    pub(super) kind: String,
    #[serde(default)]
    pub(super) payload: serde_json::Value,
    #[serde(default)]
    pub(super) auth: Option<BridgeAuth>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct BridgeResponse<T: Serialize> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) request_id: Option<String>,
    #[serde(rename = "type")]
    pub(super) kind: String,
    pub(super) ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) payload: Option<T>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct BridgeAuth {
    /// Session ID issued by the native host in `hello_response`.
    #[serde(default)]
    pub(super) session_id: Option<String>,
    /// Milliseconds since UNIX epoch (client clock).
    pub(super) ts_ms: i64,
    /// Unique nonce per request.
    pub(super) nonce: String,
    /// Base64url(no-pad) HMAC-SHA256 signature.
    pub(super) signature: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct HelloPayload {
    pub(super) extension_id: String,
    #[serde(default)]
    pub(super) _extension_version: Option<String>,
    #[serde(default)]
    pub(super) _protocol_version: Option<u32>,
    #[serde(default)]
    pub(super) client_instance_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct PairingRequestPayload {
    pub(super) extension_id: String,
    pub(super) client_instance_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct PairingFinalizePayload {
    pub(super) extension_id: String,
    pub(super) client_instance_id: String,
    pub(super) code: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct SuggestionsPayload {
    pub(super) origin: String,
    /// What kind of form the page scanned: "login" (default) or "card".
    /// The extension already sends this; older payloads without it fall
    /// back to "login" so existing behavior is unchanged.
    #[serde(default)]
    pub(super) form_type: Option<String>,
    /// Stage 4 context signals (optional): an explicit host signal, e.g. a
    /// page whose fill happens on another host's form. When omitted the
    /// origin host is the signal.
    #[serde(default)]
    pub(super) host: Option<String>,
    /// Stage 4 context signals (optional): terminal cwd (desktop bridge
    /// case) used for the repo-local map and repo discovery. Browser
    /// extensions never send it; absent signals change nothing.
    #[serde(default)]
    pub(super) cwd: Option<String>,
}

/// Card fields safe for in-page fill. Deliberately excludes CVV: fill
/// targets page DOM inputs that any page script can read; CVV is copy-only
/// (clipboard) — see BRIDGE_PROTOCOL.md.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct CardFillData {
    pub(super) card_number: String,
    pub(super) cardholder_name: String,
    pub(super) expiry_date: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct SuggestionItem {
    pub(super) item_id: String,
    pub(super) title: String,
    pub(super) username_hint: Option<String>,
    pub(super) match_strength: u8,
    pub(super) credential_type: String,
    /// The credential's stored site URL (protocol v9). Lets the popup show
    /// the domain on suggestion rows and index it in search, like 1Password.
    /// Absent for entries without a URL (cards).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) url: Option<String>,
    /// Stage 4: identity name that owns the credential. Always present in
    /// bridge responses so the popup can label entries; it is additive for
    /// older extensions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) identity: Option<String>,
}

/// Stage 4 identity-level suggestion for the requested context. Advisory
/// only — it never switches the active identity and never widens any
/// authorization gate; activation still requires `persona switch`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct ContextSuggestion {
    pub(super) identity: String,
    pub(super) score: f64,
    pub(super) reason: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct SuggestionsResponse {
    pub(super) items: Vec<SuggestionItem>,
    pub(super) suggesting_for: String,
    /// Stage 4 context suggestion; omitted when no candidate (or the layer
    /// is opted out via PERSONA_NO_CONTEXT) so old consumers see exactly the
    /// v7 payload shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) context: Option<ContextSuggestion>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct FillPayload {
    pub(super) origin: String,
    pub(super) item_id: String,
    /// Indicates this request was triggered by an explicit user action (click, keyboard).
    /// Required for fill operations to prevent background credential exfiltration.
    #[serde(default)]
    pub(super) user_gesture: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct FillResponse {
    pub(super) username: Option<String>,
    pub(super) password: Option<String>,
    /// Present only for BankCard fills; omitted (not null) for logins so the
    /// login response shape is byte-identical to before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) card: Option<CardFillData>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct TotpPayload {
    pub(super) origin: String,
    pub(super) item_id: String,
    /// Indicates this request was triggered by an explicit user action (click, keyboard).
    #[serde(default)]
    pub(super) user_gesture: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct TotpResponse {
    pub(super) code: String,
    pub(super) remaining_seconds: u32,
    pub(super) period: u32,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct CopyPayload {
    pub(super) origin: String,
    pub(super) item_id: String,
    pub(super) field: String,
    /// Indicates this request was triggered by an explicit user action (click, keyboard).
    #[serde(default)]
    pub(super) user_gesture: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct CopyResponse {
    pub(super) copied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) clear_after_seconds: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct GetItemDetailPayload {
    pub(super) item_id: String,
}

/// Explicit target value (not a toggle) so retries stay idempotent and
/// no read-modify-write race can flip a star twice.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct SetFavoritePayload {
    pub(super) item_id: String,
    pub(super) favorite: bool,
    /// Required: this writes the vault, so it must come from an explicit
    /// user action (the star click), same policy as save_credential.
    #[serde(default)]
    pub(super) user_gesture: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct SetFavoriteResponse {
    pub(super) item_id: String,
    pub(super) favorite: bool,
}

/// Display face for the popup detail pane (protocol v9). Deliberately
/// carries no secret material: passwords/TOTP codes stay behind copy /
/// get_totp, and the CVV is absent entirely — copy-only by design, never
/// rendered anywhere.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct GetItemDetailResponse {
    pub(super) item_id: String,
    pub(super) name: String,
    /// Lowercase wire kind ("password" / "totp" / "bank_card" / …), same
    /// convention as SuggestionItem.credential_type.
    pub(super) credential_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) url: Option<String>,
    pub(super) is_favorite: bool,
    pub(super) has_totp: bool,
    /// RFC3339 creation timestamp (detail-pane metadata footer).
    pub(super) created_at: String,
    /// RFC3339 last-modification timestamp.
    pub(super) updated_at: String,
    /// RFC3339 last-access timestamp; absent when the item was never read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) last_used_at: Option<String>,
    /// Structured custom fields (1Password Custom Fields section). Empty
    /// for items without the metadata blob; concealed values are omitted
    /// (copy-only, same philosophy as the CVV).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) fields: Vec<GetItemDetailField>,
    /// Bank-card display fields. `None` for non-card items.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) card: Option<GetItemDetailCard>,
    /// Identity display fields (1Password Identity face, EXT-1P-028).
    /// `None` for non-identity items. Session-gated like the card number:
    /// the caller already authenticated, so ID documents render — the
    /// never-leaves-the-scan-frame rule applies to fill/copy paths, not
    /// to the detail pane the user opened deliberately.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) identity: Option<GetItemDetailIdentity>,
    /// Secure-note body (EXT-1P-028). `None` for non-note items and for
    /// blank bodies. This is the per-item-key encrypted payload
    /// (`CredentialData::SecureNote`), not the plaintext notes column.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) secure_note: Option<GetItemDetailSecureNote>,
    /// API credential display fields (EXT-1P-028). `None` for non-key
    /// items. Key/secret/token ride the copy whitelist (machine secrets —
    /// copy is their use); permissions and expiry are display-only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) api_key: Option<GetItemDetailApiKey>,
    /// SSH key display face (EXT-1P-049). `None` for non-SSH items.
    /// Public material only — no private key field exists on this block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) ssh_key: Option<GetItemDetailSshKey>,
}

/// Secure-note display block: the body renders read-only in the pane and
/// carries no copy role (the native copy whitelist has no note arm).
#[derive(Debug, Serialize)]
pub(super) struct GetItemDetailSecureNote {
    pub(super) note: String,
}

/// API credential display block. Mirrors core `ApiKeyData` (expiry
/// flattened to an RFC3339 string); blank optionals are omitted.
#[derive(Debug, Serialize)]
pub(super) struct GetItemDetailApiKey {
    pub(super) api_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) api_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) token: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) permissions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) expires_at: Option<String>,
}

/// SSH key display block (EXT-1P-049). Deliberately carries NO private
/// key material: the agent signs with it inside the native process, and
/// the browser face has no workflow that needs it — the copy whitelist
/// only ever carries `ssh_public_key`. Fingerprint is the OpenSSH
/// display form (`SHA256:base64`, same as `ssh-keygen -lf`); absent when
/// the stored public key line is unparseable (the pane still shows the
/// raw public key in that case).
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct GetItemDetailSshKey {
    pub(super) key_type: String,
    pub(super) public_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) fingerprint: Option<String>,
}

/// Identity display block. Mirrors core `IdentityData`; every field is a
/// display string (dates stay free-form, matching 1Password's text
/// fields) and the sensitive ID documents render in the pane but have no
/// copy role — the native copy whitelist does not carry them.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct GetItemDetailIdentity {
    pub(super) first_name: String,
    pub(super) last_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) phone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) birthday: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) id_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) passport_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) driver_license: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) tax_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) organization: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) job_title: Option<String>,
}

/// One structured custom field. `value` is omitted for Concealed fields —
/// copy via the `copy` command with `field = "custom:<id>"`; the secret
/// never enters any bridge payload or the popup DOM.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct GetItemDetailField {
    pub(super) id: String,
    pub(super) label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) value: Option<String>,
    /// Wire form is the enum's serde name: "text" / "concealed" / "date".
    pub(super) field_type: CustomFieldType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) section: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct GetItemDetailCard {
    pub(super) card_number: String,
    pub(super) cardholder_name: String,
    pub(super) expiry_date: String,
    /// Absent when empty (legacy rows may carry blank descriptors).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) bank_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) card_type: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct FindForSavePayload {
    pub(super) origin: String,
    /// Username captured from the submitted form. Matching is
    /// trim + case-insensitive against the stored username.
    #[serde(default)]
    pub(super) username: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct FindForSaveMatch {
    pub(super) item_id: String,
    pub(super) name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) username: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct FindForSaveResponse {
    pub(super) matches: Vec<FindForSaveMatch>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct SaveCredentialPayload {
    pub(super) origin: String,
    /// Explicit user action on the save bar (the save/update button click). Required —
    /// the host refuses to write the vault behind a silent page event.
    #[serde(default)]
    pub(super) user_gesture: bool,
    /// Present ⇒ update that item's password; absent ⇒ create a new item.
    /// Updates are always item_id-qualified: there is no "pick a target for
    /// me and overwrite" path.
    #[serde(default)]
    pub(super) item_id: Option<String>,
    /// Submitted username (may be absent/empty for username-less forms).
    #[serde(default)]
    pub(super) username: Option<String>,
    /// Submitted password. Required — saving an empty password is refused.
    pub(super) password: String,
    /// Display name hint from the page (title / form context); falls back
    /// to the request host for new items.
    #[serde(default)]
    pub(super) name_hint: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct SaveCredentialResponse {
    pub(super) item_id: String,
    /// "created" or "updated".
    pub(super) action: String,
    pub(super) name: String,
}

/// update_item (EXT-1P-051): full-field edit of one existing item. Every
/// block is optional — absent means "leave untouched", present means
/// "replace". `data` is the kind-specific payload as an externally-tagged
/// `CredentialData` (`{"SshKey": {...}}`); its variant must match the
/// item's existing type — edits never change an item's kind. There is no
/// origin field: edits are issued from the popup's detail pane (an
/// explicit user action on a user-picked item), not from page context,
/// so the attribution guard save_credential needs does not apply here.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct UpdateItemPayload {
    pub(super) item_id: String,
    /// Explicit user action (the Edit form's Save click). Required — the
    /// host refuses to write the vault behind a silent page event.
    #[serde(default)]
    pub(super) user_gesture: bool,
    #[serde(default)]
    pub(super) title: Option<String>,
    /// Present ⇒ replace; empty/blank ⇒ clear the field.
    #[serde(default)]
    pub(super) username: Option<String>,
    #[serde(default)]
    pub(super) url: Option<String>,
    /// Present ⇒ replace the whole tag list (empty list clears).
    #[serde(default)]
    pub(super) tags: Option<Vec<String>>,
    /// New password for a Password item — merged into the existing payload
    /// (email/security questions survive untouched), same semantics as the
    /// save_credential update branch. The popup edit face never receives
    /// the current password, so "leave blank to keep" is its only mode;
    /// this field carries that change. Refused on non-Password items.
    #[serde(default)]
    pub(super) password: Option<String>,
    /// Full payload replace — the externally-tagged variant must match the
    /// item's kind (edits never change category). When both `password` and
    /// `data` arrive in one request, `password` merges first and `data`
    /// then replaces the whole payload: data wins. The shipped popup never
    /// sends both.
    #[serde(default)]
    pub(super) data: Option<CredentialData>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct UpdateItemResponse {
    pub(super) item_id: String,
    /// Which blocks were applied, in application order (metadata first,
    /// then the password merge, then the full payload): "title",
    /// "username", "url", "tags", "password", "data".
    pub(super) updated: Vec<String>,
}

/// Body of `create_item` (EXT-1P-052, parity 5.4): create one new vault
/// item of any kind that has a structured payload, from the popup's own
/// "+" pane (page-context saves keep using save_credential).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct CreateItemPayload {
    /// Absent ⇒ false ⇒ the gesture gate refuses (fail-closed, same as
    /// update_item).
    #[serde(default)]
    pub(super) user_gesture: bool,
    /// Display name; required and trimmed like update_item's.
    pub(super) title: String,
    #[serde(default)]
    pub(super) username: Option<String>,
    /// http(s)-only, same gate as update_item.
    #[serde(default)]
    pub(super) url: Option<String>,
    /// Initial tag list.
    #[serde(default)]
    pub(super) tags: Option<Vec<String>>,
    /// The externally-tagged payload — its variant IS the new item's kind
    /// (a create picks the kind once; edits can never change it).
    /// Certificate/Custom/Raw have no create face and refuse with
    /// unsupported_credential_type.
    pub(super) data: CredentialData,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct CreateItemResponse {
    pub(super) item_id: String,
    pub(super) name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct GeneratePasswordPayload {
    /// Total password length (default 16).
    #[serde(default = "default_gen_length")]
    pub(super) length: usize,
    /// Include lowercase (default true).
    #[serde(default = "default_gen_true")]
    pub(super) include_lowercase: bool,
    /// Include uppercase (default true).
    #[serde(default = "default_gen_true")]
    pub(super) include_uppercase: bool,
    /// Include digits (default true).
    #[serde(default = "default_gen_true")]
    pub(super) include_digits: bool,
    /// Include symbols (default true).
    #[serde(default = "default_gen_true")]
    pub(super) include_symbols: bool,
    /// Pronounceable alternating consonant/vowel pattern (default false).
    #[serde(default)]
    pub(super) pronounceable: bool,
    /// Diceware-style passphrase word count (3-10). Overrides length/sets.
    #[serde(default)]
    pub(super) words: Option<usize>,
}

pub(super) fn default_gen_length() -> usize {
    16
}

pub(super) fn default_gen_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct GeneratePasswordResponse {
    pub(super) password: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct PasskeyListPayload {
    pub(super) origin: String,
    /// Indicates this request was triggered by an explicit user action
    /// (the WebAuthn call Persona intercepts). Required.
    #[serde(default)]
    pub(super) user_gesture: bool,
    /// Relying party ID. Defaults to the origin's effective host.
    #[serde(default)]
    pub(super) rp_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct PasskeyCreatePayload {
    pub(super) origin: String,
    /// Indicates this request was triggered by an explicit user action.
    #[serde(default)]
    pub(super) user_gesture: bool,
    /// `PublicKeyCredentialCreationOptions` in JSON form; BufferSource fields
    /// (challenge, user.id, ...) are base64url strings serialized by the
    /// extension before forwarding.
    pub(super) request_json: serde_json::Value,
    /// Raw clientDataJSON bytes produced by the browser (base64url, no pad).
    /// The core only hashes these — never reassembled or inspected further.
    pub(super) client_data_json_b64: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct PasskeyAssertPayload {
    pub(super) origin: String,
    /// Indicates this request was triggered by an explicit user action
    /// (the selection-UI click). Required — silent signing is refused.
    #[serde(default)]
    pub(super) user_gesture: bool,
    /// The passkey the user picked in the selection UI. Missing ⇒ refuse.
    pub(super) item_id: String,
    /// Raw clientDataJSON bytes produced by the browser (base64url, no pad).
    pub(super) client_data_json_b64: String,
    /// Mirror of `PublicKeyCredentialRequestOptions.userVerification`:
    /// the extension maps "discouraged" to false. Default true.
    #[serde(default = "default_true")]
    pub(super) user_verification: bool,
}

pub(super) fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct PasskeyListItem {
    pub(super) id: String,
    pub(super) rp_id: String,
    pub(super) user_name: Option<String>,
    pub(super) user_display_name: Option<String>,
    pub(super) identity_name: Option<String>,
    pub(super) created_at: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct PasskeyCreateResponse {
    pub(super) item_id: String,
    pub(super) credential_id_b64: String,
    /// `none`-format attestation object (CBOR bytes, base64url).
    pub(super) attestation_object_b64: String,
    /// Echoed back so the page's PublicKeyCredential can carry the exact
    /// bytes the authenticator attested over.
    pub(super) client_data_json_b64: String,
    pub(super) transports: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct PasskeyAssertResponse {
    pub(super) item_id: String,
    pub(super) credential_id_b64: String,
    pub(super) authenticator_data_b64: String,
    pub(super) signature_der_b64: String,
    pub(super) user_handle_b64: String,
}

// ---- Vault health scan (bridge protocol v8) ----

/// No request fields today: the scan runs with core defaults (zxcvbn score
/// < 3 = weak, stale after 365 days, expiry warning 30 days). A
/// payload is still sent (`{}`) so the frame shape stays uniform.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct HealthScanPayload {}

/// One flagged credential. Metadata only — item id, display name and the
/// issue facts (score / group size / site key / days); never the secret.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct HealthScanIssue {
    pub(super) item_id: String,
    pub(super) name: String,
    pub(super) severity: String,
    pub(super) detail: String,
    /// WeakPassword only: the zxcvbn score (0-4) the password scored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) score: Option<u8>,
    /// ReusedPassword only: how many credentials share the secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) group_size: Option<usize>,
    /// TwoFactorAvailable only: normalized site key (TLD+1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) site: Option<String>,
    /// StaleUnchanged only: days since the last update.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) days: Option<i64>,
    /// BreachedPassword only: how many times the secret appears in the
    /// breach corpus (k-anonymity check; the plaintext never left the
    /// scan frame).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) breach_count: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct HealthScanResponse {
    pub(super) scanned_at: String,
    pub(super) total_credentials: usize,
    /// zxcvbn score below the configured threshold.
    pub(super) weak: Vec<HealthScanIssue>,
    /// Same plaintext secret shared by more than one credential.
    pub(super) reused: Vec<HealthScanIssue>,
    /// Directory site whose login has no TOTP-like credential covering it.
    pub(super) no_totp: Vec<HealthScanIssue>,
    /// Untouched longer than the staleness window.
    pub(super) stale: Vec<HealthScanIssue>,
    /// Stored site URL served over plain HTTP.
    pub(super) insecure: Vec<HealthScanIssue>,
    /// Secrets the breach corpus knows (check_breaches only; empty on
    /// health_scan — the offline scan never runs the breach rule).
    pub(super) breached: Vec<HealthScanIssue>,
    /// Issue counts keyed by severity ("high"/"medium"/"low").
    pub(super) counts: std::collections::HashMap<String, usize>,
    /// `skipped`: the bridge runs offline rules only (no breach corpus
    /// consultation — that is a network call the host does not make).
    pub(super) breach_status: String,
}

/// Body of `set_autolock`: seconds of inactivity before the daemon locks
/// (the CLI/desktop `security.auto_lock_timeout` setting). **0 disables
/// auto-lock entirely** — that is the CLI's "never" preset; 1Password's
/// "immediately" tier has no representable value here.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct SetAutolockPayload {
    pub(super) inactivity_timeout_secs: u64,
}

/// Reply for both `get_autolock` and `set_autolock`.
#[derive(Debug, Serialize)]
pub(super) struct AutolockResponse {
    pub(super) inactivity_timeout_secs: u64,
}

/// Reply for `lock_now`: the vault is locked (the bridge's master
/// password env is cleared; every unlocked path re-derives from it).
#[derive(Debug, Serialize)]
pub(super) struct LockNowResponse {
    pub(super) locked: bool,
}

// --- Attachments (EXT-1P-048) -------------------------------------------

/// Body of `list_attachments`: the vault item whose files to enumerate.
/// Metadata only — bytes ride `download_attachment` exclusively.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct ListAttachmentsPayload {
    pub(super) item_id: String,
}

/// One attachment's metadata (desktop SerializableAttachment subset —
/// the fields the pane can render; storage paths and hashes stay native).
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct BridgeAttachment {
    pub(super) id: String,
    pub(super) filename: String,
    pub(super) mime_type: String,
    pub(super) size: u64,
    pub(super) is_encrypted: bool,
    pub(super) created_at: String,
}

/// Reply for `list_attachments`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct ListAttachmentsResponse {
    pub(super) item_id: String,
    pub(super) attachments: Vec<BridgeAttachment>,
}

/// Body of `download_attachment`. A user gesture is required: this is a
/// copy-class read — the file's plaintext leaves the native app entirely.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct DownloadAttachmentPayload {
    pub(super) attachment_id: String,
    #[serde(default)]
    pub(super) user_gesture: bool,
}

/// Reply for `download_attachment`: base64 file content (size-capped —
/// the NMH JSON channel is not a bulk transfer path).
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct DownloadAttachmentResponse {
    pub(super) attachment_id: String,
    pub(super) filename: String,
    pub(super) mime_type: String,
    pub(super) size: u64,
    pub(super) data_b64: String,
}

/// Body of `delete_attachment` (blob + metadata, desktop semantics).
/// Write path — gesture-gated like save_credential/set_favorite.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct DeleteAttachmentPayload {
    pub(super) attachment_id: String,
    #[serde(default)]
    pub(super) user_gesture: bool,
}

/// Reply for `list_attachment_items` (EXT-1P-048 step 2): item ids with at
/// least one active attachment on this device — the popup Documents
/// sidebar bucket. Device-local by design (blobs do not sync in v1).
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct ListAttachmentItemsResponse {
    pub(super) item_ids: Vec<String>,
}

/// `list_items` request (protocol v11): metadata-only vault listing for the
/// popup's local face — the list source that works without a Connect server.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct ListItemsPayload {
    /// Case-insensitive substring filter over name + username; absent or
    /// blank = all items.
    #[serde(default)]
    pub(super) query: Option<String>,
}

/// One row of the popup's local vault list (protocol v11). Metadata only:
/// no password/TOTP/secret material ever rides this — secrets stay behind
/// copy / get_totp / get_item_detail.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct ListItemEntry {
    pub(super) item_id: String,
    pub(super) name: String,
    /// Lowercase wire kind, same convention as SuggestionItem.
    pub(super) credential_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) username_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) url: Option<String>,
    pub(super) is_favorite: bool,
    pub(super) has_totp: bool,
    /// RFC3339 last-modification timestamp (the list's sort key).
    pub(super) updated_at: String,
    /// The item's real vault tags (additive v11 field; omitted when
    /// empty so tag-less rows keep the original wire shape). The popup's
    /// tag filter combines them with the kind/favorite/search filters on
    /// the local face; bridges predating the field omit it and older
    /// extensions ignore it — no version bump needed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) tags: Vec<String>,
}

/// Reply for `list_items`. `total` is the full filtered count even when the
/// reply itself stopped at the defensive cap.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct ListItemsResponse {
    pub(super) items: Vec<ListItemEntry>,
    pub(super) total: usize,
    /// True when the host stopped at the 500-row cap (the 1 MB native
    /// messaging frame ceiling is reached around 4k rows); `query` is the
    /// intended large-vault navigation.
    pub(super) truncated: bool,
}

/// `list_deleted` request (protocol v12): the Trash rail's metadata listing.
/// Same shape as [`ListItemsPayload`] so the popup's search box can drive
/// both faces with one input.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct ListDeletedPayload {
    /// Case-insensitive substring filter over name + username; absent or
    /// blank = all trashed items.
    #[serde(default)]
    pub(super) query: Option<String>,
}

/// One row of the Trash listing (protocol v12). Deliberately the narrowest
/// useful metadata set — item id, name, kind and the two timestamps — with
/// **no** secret material: the restored content comes back from the encrypted
/// item row on this device only when `restore_trashed` is asked for it, and
/// neither face here ever touches `encrypted_data` or the wrapped item key.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct ListDeletedEntry {
    pub(super) item_id: String,
    pub(super) name: String,
    /// Lowercase wire kind, same convention as [`ListItemEntry`].
    pub(super) credential_type: String,
    /// RFC3339 soft-delete time — when the item moved to the Trash. Always
    /// present in practice (a row only reaches the Trash listing with the
    /// marker set); the field is a string so an absent marker degrades to the
    /// last modification rather than dropping the row.
    pub(super) deleted_at: String,
    /// RFC3339 last-modification timestamp of the item itself (before it was
    /// trashed) — the "restorable state" the rail shows.
    pub(super) updated_at: String,
}

/// Reply for `list_deleted`. Same `total`/`truncated` contract as
/// [`ListItemsResponse`].
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct ListDeletedResponse {
    pub(super) items: Vec<ListDeletedEntry>,
    pub(super) total: usize,
    pub(super) truncated: bool,
}

/// `restore_trashed` request (protocol v12): revive one item out of the
/// Trash. Gesture-gated like `set_favorite` — restoring is a write to the
/// vault (it also emits a higher-lamport sync op), so it must come from an
/// explicit user action.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct RestoreTrashedPayload {
    pub(super) item_id: String,
    /// Required: this writes the vault (marker cleared + a restore op pushed
    /// to the sync group), so it must be an explicit user action.
    #[serde(default)]
    pub(super) user_gesture: bool,
}

/// Reply for `restore_trashed`. `restored` is always true on success — a
/// second restore of the same id fails with `not_in_trash` instead, so the
/// field records the outcome of this call, not the item's eventual state.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct RestoreTrashedResponse {
    pub(super) item_id: String,
    pub(super) restored: bool,
}

/// `purge_trashed` request (protocol v12): permanently delete one item out of
/// the Trash. Gesture-gated like `restore_trashed` — this is the irreversible
/// path (the row, its attachments and the retained ciphertext all go, and the
/// hard tombstone blocks any offline old version from reviving it).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct PurgeTrashedPayload {
    pub(super) item_id: String,
    /// Required: an irreversible delete must be an explicit user action.
    #[serde(default)]
    pub(super) user_gesture: bool,
}

/// Reply for `purge_trashed`. `purged` is always true on success — a second
/// purge of the same id fails with `not_in_trash` instead, so the field
/// records the outcome of this call, not the item's eventual state.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) struct PurgeTrashedResponse {
    pub(super) item_id: String,
    pub(super) purged: bool,
}
