//! /api sub-routers: the unified error shape, request-body guards and the events endpoint.

#[cfg(feature = "full")]
mod accounts;
#[cfg(feature = "full")]
mod admin;
#[cfg(feature = "full")]
mod auth;
#[cfg(feature = "full")]
mod backups;
#[cfg(feature = "full")]
mod emergency_access;
#[cfg(feature = "full")]
mod events;
#[cfg(feature = "full")]
mod notifications;
#[cfg(feature = "full")]
mod number_matching;
#[cfg(feature = "full")]
mod oidc;
#[cfg(feature = "full")]
mod orgs;
mod pairing;
#[cfg(feature = "full")]
mod scim;
#[cfg(feature = "full")]
pub(crate) mod sends;
#[cfg(feature = "full")]
mod sso;
mod sync;

#[cfg(feature = "full")]
use axum::extract::Request;
use axum::http::{header, HeaderName, HeaderValue, StatusCode};
#[cfg(feature = "full")]
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

#[cfg(feature = "full")]
pub use crate::icons::proxy_icon as icons_proxy_icon;
#[cfg(feature = "full")]
pub use accounts::{
    account_srp_challenge, account_srp_register, account_srp_verify, authorize_device,
    create_account_session, duo_challenge, duo_enroll, duo_status, email_challenge, email_enroll,
    email_status, email_verify, generate_recovery_codes, get_account, list_account_devices,
    passkey_create_options, passkey_login_options, passkey_register, register_account,
    revoke_account_device, revoke_account_session, set_account_public_key, totp_challenge,
    totp_disable, totp_enroll, totp_status, totp_verify, verify_recovery_code, yubikey_challenge,
    yubikey_enroll, yubikey_status, AccountWebauthnState,
};
#[cfg(feature = "full")]
pub use admin::{
    admin_compliance_matrix, admin_decommission_org, admin_diagnostics, admin_get_policies,
    admin_grant_super_admin, admin_list_super_admins, admin_list_user_devices, admin_login_watch,
    admin_org_events_export, admin_org_events_search, admin_revoke_super_admin,
    admin_revoke_user_device, admin_update_policy, audit_export as admin_audit_export,
    audit_search as admin_audit_search, list_orgs as admin_list_orgs,
    list_users as admin_list_users, overview as admin_overview,
    revoke_user_sessions as admin_revoke_user_sessions, set_org_status as admin_set_org_status,
    set_user_status as admin_set_user_status, update_org_quota as admin_update_org_quota,
};
#[cfg(feature = "full")]
pub use auth::{
    challenge as auth_challenge, devices as auth_login_devices, register as auth_register,
    verify as auth_verify,
};
#[cfg(feature = "full")]
pub use backups::{delete, download, list, size_guard, upload};
#[cfg(feature = "full")]
pub use emergency_access::{
    accept_emergency_access, approve_emergency_access, cancel_emergency_access,
    confirm_emergency_access, create_emergency_access, get_emergency_access,
    initiate_emergency_access, list_emergency_access, reject_emergency_access,
    release_emergency_access,
};
#[cfg(feature = "full")]
pub use events::{ingest, query};
#[cfg(feature = "full")]
pub use notifications::notifications_routes;
#[cfg(feature = "full")]
pub use number_matching::{
    alerts as nm_alerts, challenge_status as nm_challenge_status, create_challenge as nm_create,
    enroll_key as nm_enroll_key, inbox as nm_inbox, submit_response as nm_submit_response,
};
#[cfg(feature = "full")]
pub use orgs::api_keys::{
    dummy_phc as org_api_key_dummy_phc, verify_secret as verify_org_api_secret,
};
#[cfg(feature = "full")]
pub use orgs::{
    accept_invite as org_accept_invite, confirm_member as org_confirm_member,
    create_api_key as org_create_api_key, create_collection as org_create_collection,
    create_group as org_create_group, create_org, delete_collection as org_delete_collection,
    delete_group as org_delete_group, delete_org, download_attachment as org_download_attachment,
    escrow_reset_key as org_escrow_reset_key, get_my_key_envelope as org_get_my_key_envelope,
    get_org, invite_member as org_invite_member, list_api_keys as org_list_api_keys,
    list_attachments as org_list_attachments, list_collection_access as org_list_collection_access,
    list_collections as org_list_collections, list_events as org_list_events,
    list_group_members as org_list_group_members, list_groups as org_list_groups,
    list_members as org_list_members, list_my_orgs, list_policies as org_list_policies,
    machine_create_collection as org_machine_create_collection,
    machine_create_group as org_machine_create_group,
    machine_delete_collection as org_machine_delete_collection,
    machine_delete_group as org_machine_delete_group,
    machine_invite_member as org_machine_invite_member,
    machine_list_collections as org_machine_list_collections,
    machine_list_group_members as org_machine_list_group_members,
    machine_list_groups as org_machine_list_groups,
    machine_list_members as org_machine_list_members,
    machine_set_group_members as org_machine_set_group_members,
    machine_update_collection as org_machine_update_collection,
    machine_update_group as org_machine_update_group,
    perform_password_reset as org_perform_password_reset, purge_attachment as org_purge_attachment,
    remove_member as org_remove_member, restore_attachment as org_restore_attachment,
    revoke_api_key as org_revoke_api_key, rotate_api_key as org_rotate_api_key,
    set_collection_access as org_set_collection_access, set_group_members as org_set_group_members,
    set_policy as org_set_policy, trash_attachment as org_trash_attachment,
    update_collection as org_update_collection, update_group as org_update_group,
    update_member_role as org_update_member_role, update_org,
    upload_attachment as org_upload_attachment, withdraw_reset_key as org_withdraw_reset_key,
    MAX_ATTACHMENT_BYTES,
};
#[cfg(feature = "full")]
pub use orgs::{
    create_scim_token as org_create_scim_token, list_scim_tokens as org_list_scim_tokens,
    revoke_scim_token as org_revoke_scim_token, rotate_scim_token as org_rotate_scim_token,
};
// MT-IAM-001a SCIM 2.0 directory sync (单3): router instead of handlers —
// the provisioning face mounts at the server root (/scim/v2), like the OIDC
// browser face; build_relay_router omits it.
#[cfg(feature = "full")]
pub(crate) use scim::{routes as scim_routes, scim_unauthorized};
#[cfg(feature = "full")]
pub use sends::{
    access_send, create_send, delete_send, get_send, list_sends, send_access_silence_guard,
    set_send_disabled, spawn_send_cleanup, update_send, upload_send_file, MAX_SEND_FILE_BYTES,
};
// MT-IAM-001b enterprise SSO (OIDC relying party): the browser-facing login +
// callback pair under /api/v1/auth/sso, and the owner/admin group-mapping
// CRUD under /api/v1/orgs/{org_id}/sso-mappings.
#[cfg(feature = "full")]
pub use sso::{
    create_sso_mapping, delete_sso_mapping, list_sso_mappings, sso_callback, sso_login,
    update_sso_mapping,
};
// OIDC provider face (单3): routers instead of handlers — the browser face
// mounts at the server root, management under /api/v1/oidc, discovery at
// /.well-known/* (lib.rs wires them; build_relay_router omits all three).
#[cfg(feature = "full")]
pub(crate) use oidc::{
    browser_routes as oidc_browser_routes, discovery as oidc_discovery, jwks as oidc_jwks,
    management_routes as oidc_management_routes,
};
pub use pairing::{
    create_session as pairing_create_session, delete_session as pairing_delete_session,
    post_to_guest as pairing_post_to_guest, post_to_host as pairing_post_to_host,
    session_info as pairing_session_info, take_to_guest as pairing_take_to_guest,
    take_to_host as pairing_take_to_host,
};
pub use sync::{
    delete_device as sync_delete_device, get_group_keys as sync_get_group_keys,
    get_snapshot as sync_get_snapshot, list_devices as sync_list_devices, pull as sync_pull,
    push as sync_push, put_device_remark as sync_put_device_remark,
    put_group_key as sync_put_group_key, put_snapshot as sync_put_snapshot,
    register_device as sync_register_device, rotate_begin as sync_rotate_begin,
    status as sync_status,
};

/// Request body limit (on-the-wire bytes). Requests carrying Content-Length are
/// pre-checked by `payload_size_guard` for a deterministic 413 — this is the real limit
/// for compressed transport; `DefaultBodyLimit` applies to /events on the decompressed
/// plaintext (see [`MAX_DECOMPRESSED_BODY_BYTES`]).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Decompressed plaintext limit (decompression-bomb defense). Theoretical largest
/// legitimate batch: 500 entries x per-field limits ~= 9.5 MiB, so 10 MiB leaves headroom.
/// The `DefaultBodyLimit` nested inside `RequestDecompressionLayer` applies to the
/// decompressed body and also covers chunked requests (no Content-Length on that path, so
/// the wire pre-check is skipped).
#[cfg(feature = "full")]
pub const MAX_DECOMPRESSED_BODY_BYTES: usize = 10 * 1024 * 1024;

/// Content-Length pre-check: over-limit requests get an immediate 413 without reading the
/// body and without entering authentication.
#[cfg(feature = "full")]
pub async fn payload_size_guard(req: Request, next: Next) -> Response {
    let too_large = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|len| len > MAX_BODY_BYTES);
    if too_large {
        ApiError::payload_too_large().into_response()
    } else {
        next.run(req).await
    }
}

/// The peer IP as seen by the login-awareness ledger (PERSONA-DEVALERT-001):
/// the real connection address when the server was started with connect
/// info, else the reverse-proxy headers (`X-Forwarded-For` first entry /
/// `X-Real-IP`), else the literal `unknown`. Inserted as a request extension
/// by [`peer_ip_guard`] so handlers read it without failing when the server
/// runs without connect info (router.oneshot tests).
#[derive(Clone, Debug)]
#[cfg(feature = "full")]
pub struct PeerIp(pub std::sync::Arc<String>);

/// Socket address first (spoof-proof), then `X-Forwarded-For`/`X-Real-IP`
/// for callers without connect info (oneshot tests / embedded hosts only —
/// the production entrypoint always supplies ConnectInfo). The header
/// fallback is client-controlled whenever it is reachable, so it must never
/// be enabled as a proxy-IP source without trusting that client.
#[cfg(feature = "full")]
pub async fn peer_ip_guard(mut req: Request, next: Next) -> Response {
    let ip = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0.ip().to_string())
        .or_else(|| {
            req.headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(',').next())
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        })
        .or_else(|| {
            req.headers()
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        })
        .unwrap_or_else(|| "unknown".to_string());
    req.extensions_mut().insert(PeerIp(std::sync::Arc::new(ip)));
    next.run(req).await
}

/// Unified error shape: `{"error":{"code","message","items":[...]}}`.
///
/// The inner `Box` keeps `Result<_, ApiError>` small (avoids clippy::result_large_err).
#[derive(Debug)]
pub struct ApiError(Box<ApiErrorInner>);

#[derive(Debug)]
struct ApiErrorInner {
    status: StatusCode,
    extra_header: Option<(HeaderName, HeaderValue)>,
    body: ErrorBody,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: ErrorDetail,
}

#[derive(Debug, Serialize)]
struct ErrorDetail {
    code: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    items: Vec<ErrorItem>,
}

/// Per-entry error pinpointing for batch validation.
#[derive(Debug, Serialize)]
pub(crate) struct ErrorItem {
    pub(crate) index: Option<usize>,
    pub(crate) field: String,
    pub(crate) issue: String,
}

impl ErrorItem {
    pub(crate) fn at(index: usize, field: &str, issue: impl Into<String>) -> Self {
        Self {
            index: Some(index),
            field: field.to_owned(),
            issue: issue.into(),
        }
    }

    pub(crate) fn batch(field: &str, issue: impl Into<String>) -> Self {
        Self {
            index: None,
            field: field.to_owned(),
            issue: issue.into(),
        }
    }
}

impl ApiError {
    /// 422: batch validation failed (with per-entry items).
    pub fn validation(message: impl Into<String>, items: Vec<ErrorItem>) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            message,
            items,
        )
    }

    /// 400/415: request-layer errors such as JSON deserialization (reuses axum
    /// rejection's status code).
    pub fn rejection(status: StatusCode, message: impl Into<String>) -> Self {
        Self::new(status, "bad_request", message, Vec::new())
    }

    /// 401: missing or wrong Bearer token (with WWW-Authenticate).
    pub fn unauthorized() -> Self {
        let mut error = Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing or invalid bearer token",
            Vec::new(),
        );
        error.0.extra_header = Some((header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer")));
        error
    }

    /// 503: PERSONA_SERVER_TOKEN not configured, fail-closed.
    pub fn disabled() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "api_disabled",
            "API is disabled: PERSONA_SERVER_TOKEN is not configured",
            Vec::new(),
        )
    }

    /// 413: request body over limit (events' wire limit is [`MAX_BODY_BYTES`]; the backup
    /// limit is built by backups::size_guard from AppState.max_backup_bytes).
    #[cfg(feature = "full")]
    pub fn payload_too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            format!("request body exceeds {MAX_BODY_BYTES} bytes"),
            Vec::new(),
        )
    }

    /// 413: request body over limit (custom limit, used by the backup path).
    pub fn payload_too_large_with(limit_bytes: usize) -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            format!("request body exceeds {limit_bytes} bytes"),
            Vec::new(),
        )
    }

    /// 409: the resource already exists (e.g. a duplicate sync device name — the public
    /// key must not be silently replaced).
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", message, Vec::new())
    }

    /// 403: authenticated but not allowed on this resource (number matching: only the
    /// targeted approver may answer a challenge, only the requester may poll its status).
    #[cfg(feature = "full")]
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message, Vec::new())
    }

    /// 429: rate limited (number matching anti-bombing: per-minute challenge cap, or
    /// silence period after consecutive rejections).
    #[cfg(feature = "full")]
    pub fn too_many_requests(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            message,
            Vec::new(),
        )
    }

    /// The single refusal shape of the DR-7 anonymous access endpoint: every
    /// reason — unknown id, expired, `deletion_date` passed, `disabled`, an
    /// exhausted `max_access_count`, a wrong or missing access password, a
    /// throttled peer — answers with this 404 body, so the response cannot tell
    /// the reasons apart (no existence/expiry oracle). The message lives here
    /// (not in the sends module) so the relay subset, which does not build the
    /// sends surface, still compiles the shared error constructor.
    #[cfg(feature = "full")]
    pub fn send_denied() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "absent",
            "send not available",
            Vec::new(),
        )
    }

    /// 404: not in the route table (the fallback).
    pub(crate) fn not_found() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such route",
            Vec::new(),
        )
    }

    /// 404: the resource does not exist (the route is there but there is nothing to
    /// return yet — e.g. a library snapshot that has never been uploaded). Same status as
    /// the fallback's not_found but a different code, so clients can tell them apart.
    pub fn absent(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "absent", message, Vec::new())
    }

    /// 503: the DR-10 TOTP second factor cannot be configured because
    /// `PERSONA_SERVER_SECRET_KEY` is unset (MT-RT-001c). Fail-closed: the
    /// enrollment is refused rather than stored in the clear.
    #[cfg(feature = "full")]
    pub fn two_factor_unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "two_factor_unavailable",
            "two-factor authentication is not available on this server: PERSONA_SERVER_SECRET_KEY is not configured",
            Vec::new(),
        )
    }

    /// 503: the DR-10 email-code second factor cannot work here (MT-RT-001d):
    /// SMTP is unconfigured, or the account has no address to mail to. Same
    /// error code as [`two_factor_unavailable`] — the client can only tell "the
    /// second factor cannot be used right now", which is the whole point: at
    /// login the refusal must fail the sign-in closed, never fall back to
    /// password-only.
    #[cfg(feature = "full")]
    pub fn email_two_factor_unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "two_factor_unavailable",
            "email two-factor authentication is not available on this server: PERSONA_SMTP_HOST is not configured or the account has no email address",
            Vec::new(),
        )
    }

    /// 503: an external second-factor validator (YubiCloud / Duo, MT-RT-001e)
    /// could not produce a trustworthy answer — unreachable, timed out, or
    /// answered an error. Same fail-closed code as the other two-factor
    /// outages: the login is refused, never downgraded to password-only. The
    /// `detail` names the class of failure only (never a credential).
    #[cfg(feature = "full")]
    pub fn second_factor_validator_unavailable(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "two_factor_unavailable",
            format!(
                "the second-factor validation service is unavailable: {}",
                detail.into()
            ),
            Vec::new(),
        )
    }

    /// 503: the enterprise SSO (MT-IAM-001b) surface is not configured:
    /// `PERSONA_SSO_ISSUER` / `PERSONA_SSO_CLIENT_ID` / `PERSONA_SSO_REDIRECT_URI`
    /// are unset. Fail-closed and shape-uniform, like the other disabled
    /// surfaces — there are no fake SSO endpoints.
    #[cfg(feature = "full")]
    pub fn sso_disabled() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "sso_disabled",
            "SSO is not available on this server: PERSONA_SSO_ISSUER is not configured",
            Vec::new(),
        )
    }

    /// 503: the enterprise IdP could not be reached or answered an unusable
    /// document during an SSO login (MT-IAM-001b). Refused, never downgraded
    /// to a passwordless login. The `detail` names the class of failure
    /// only — never a credential, code or token.
    #[cfg(feature = "full")]
    pub fn sso_unavailable(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "sso_unavailable",
            format!("the identity provider is unavailable: {}", detail.into()),
            Vec::new(),
        )
    }

    /// 401: an SSO assertion failed verification (MT-IAM-001b) — unknown /
    /// expired / reused `state`, a refused code exchange, a bad signature, or
    /// a mismatched `iss` / `aud` / `exp` / `nonce` / unsupported alg. The
    /// answer is uniform for every reason (the reason is logged, never
    /// returned) so the callback carries no verification oracle, and no
    /// session is ever issued.
    #[cfg(feature = "full")]
    pub fn sso_refused() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "sso_unauthorized",
            "sign-in with your identity provider failed",
            Vec::new(),
        )
    }

    /// 500: internal error; details go to the logs only and are never exposed.
    pub fn internal(error: impl std::fmt::Display) -> Self {
        tracing::error!(%error, "internal server error");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "internal server error",
            Vec::new(),
        )
    }

    fn new(
        status: StatusCode,
        code: &'static str,
        message: impl Into<String>,
        items: Vec<ErrorItem>,
    ) -> Self {
        Self(Box::new(ApiErrorInner {
            status,
            extra_header: None,
            body: ErrorBody {
                error: ErrorDetail {
                    code,
                    message: message.into(),
                    items,
                },
            },
        }))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let inner = self.0;
        let mut response = (inner.status, axum::Json(inner.body)).into_response();
        if let Some((name, value)) = inner.extra_header {
            response.headers_mut().insert(name, value);
        }
        response
    }
}

// ---- Stable cursor codec (shared by events/backups/oplog pagination) ----
// base64url("v1:{millisecond timestamp}:{row id}"), unpadded. The codec itself lives in
// persona_shared::cursor — the core engine needs to decode a local cursor back into
// a seq to get "this machine's synced water level" (sync-group-mode §II.5.5), so the
// single source of truth for the format lives in core; here we keep only the old
// ApiError-wrapped signature so the three call sites need no change.

pub(crate) fn encode_cursor(ms: i64, id: &str) -> String {
    persona_shared::cursor::encode_cursor(ms, id)
}

pub(crate) fn decode_cursor(raw: &str) -> Result<(i64, String), ApiError> {
    persona_shared::cursor::decode_cursor(raw).map_err(|_| {
        ApiError::validation(
            "invalid cursor",
            vec![ErrorItem::batch("cursor", "malformed cursor token")],
        )
    })
}

#[cfg(test)]
mod tests {
    use super::{decode_cursor, encode_cursor};

    #[test]
    fn cursor_roundtrip() {
        let encoded = encode_cursor(1_758_182_400_123, "0e2c5a6b-1c2d-3e4f-5a6b-7c8d9e0f1a2b");
        let (ms, id) = decode_cursor(&encoded).unwrap();
        assert_eq!(ms, 1_758_182_400_123);
        assert_eq!(id, "0e2c5a6b-1c2d-3e4f-5a6b-7c8d9e0f1a2b");
    }

    #[test]
    fn cursor_rejects_garbage() {
        assert!(decode_cursor("not-a-cursor").is_err());
        assert!(decode_cursor("").is_err());
        // base64url-decodable but not a v1 prefix / missing id / missing milliseconds
        assert!(decode_cursor("aXY6").is_err());
        assert!(decode_cursor("djE6MTIz").is_err()); // "v1:123" has no id segment
    }
}
