//! Persona sync server library: router and handlers.
//!
//! Kept in a library target so the handlers stay unit-testable; the binary in
//! `main.rs` only wires configuration and binds the listener (and is excluded
//! from coverage measurement).
//!
//! Endpoints: `/`, `/health` and `/metrics` are unauthenticated; `/api/v1/events`
//! (POST ingest / GET query) and `/api/v1/backups` (encrypted backup custody:
//! POST upload / GET list / GET single download / DELETE) require a Bearer
//! token (503 fail-closed when unconfigured); see [`auth`] and [`api`].

mod api;
pub mod auth;
pub mod db;
pub mod duo;
/// DR-11 favicon privacy proxy (MT-RT-001f). Compiled only for the full
/// server: the relay build has no icon route, so it has no use for the proxy.
#[cfg(feature = "full")]
pub mod icons;
pub mod login_watch;
pub mod mail;
pub mod metrics;
mod notifications;
/// MT-IAM-001b enterprise SSO (the OIDC relying-party HTTP client). Compiled
/// only for the full server: the relay has no identity surface.
#[cfg(feature = "full")]
pub mod sso;
pub mod state;
pub mod yubikey;

use axum::extract::{DefaultBodyLimit, MatchedPath, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{middleware, Router};

pub use state::AppState;

/// Build the application router (full surface: events/backups/auth/
/// accounts/sync/pairing + the OIDC provider face). `persona-server` entry.
#[cfg(feature = "full")]
pub fn build_router(state: AppState) -> Router {
    // Browser face nests at /oidc/* and the discovery documents sit at the
    // server ROOT (the issuer URL in /.well-known/openid-configuration is
    // just the origin). The management face rides /api/v1 like the other
    // bearer-gated surfaces. build_relay_router serves none of this.
    let browser_face = Router::new()
        .nest("/oidc", api::oidc_browser_routes())
        .route(
            "/.well-known/openid-configuration",
            get(api::oidc_discovery),
        )
        .route("/.well-known/jwks.json", get(api::oidc_jwks))
        // MT-IAM-001a SCIM 2.0 directory sync: the provisioning face mounts at
        // the server root (/scim/v2). It carries its own org-scoped Bearer
        // gate (require_scim_bearer) and never passes through any account
        // gate; build_relay_router serves none of this.
        .nest("/scim", api::scim_routes(&state));
    with_base(full_api(&state), browser_face, state)
}

/// Starts the Send cleanup task (MT-COLLAB-001, DR-7) on the given state — the
/// background sweep that expires Sends past their `deletion_date` and unlinks
/// their files. Called from the binary entry point; tests and the relay binary
/// never call it, so they stay quiet.
#[cfg(feature = "full")]
pub fn build_router_sends_cleanup(state: &AppState, interval_secs: u64) {
    api::spawn_send_cleanup(
        state.clone(),
        std::time::Duration::from_secs(interval_secs.max(1)),
    );
}

/// Build the relay-only router (`persona-relay` entry): just the E2EE sync
/// and pairing mailbox surfaces — a dumb encrypted courier. The base
/// endpoints `/`, `/health` and `/metrics` plus the metrics/CORS layers
/// stay so probes and monitoring keep working; the account/backup/auth/
/// event surfaces are absent by construction (the relay crate never
/// serves them).
pub fn build_relay_router(state: AppState) -> Router {
    // Both binaries may be built together with the full feature enabled.
    // The relay still has only the static bearer identities and relay schema.
    #[cfg(feature = "full")]
    let state = AppState {
        srp: None,
        // The relay is a dumb encrypted courier: it carries no account
        // surface, so the SSO client (and its IdP configuration) is dropped.
        sso: None,
        ..state
    };
    let api = Router::new()
        .nest("/sync", sync_routes(&state, false))
        .nest("/pairing", pairing_routes());
    with_base(api, Router::new(), state)
}

/// Full `/api/v1` sub-routes: events/backups/auth/accounts/sync/nm/pairing.
/// Request order is payload_size_guard -> require_bearer -> RequestDecompressionLayer
/// -> handler (a later `.layer` is the outer one). Body limits: payload_size_guard
/// pre-checks wire bytes by Content-Length (the real cap for gzip transport);
/// DefaultBodyLimit applies via extensions to the body the extractor reads — placed
/// inside the decompression layer it becomes the "post-decompression plaintext"
/// limit (guards against decompression bombs and also covers chunked requests
/// without Content-Length).
#[cfg(feature = "full")]
fn full_api(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/events", post(api::ingest).get(api::query))
        .nest("/nm", nm_routes(state))
        .layer(DefaultBodyLimit::max(api::MAX_DECOMPRESSED_BODY_BYTES))
        .layer(tower_http::decompression::RequestDecompressionLayer::new())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_bearer,
        ))
        .layer(middleware::from_fn(api::payload_size_guard))
        // Backup sub-routes: independent middleware stack (layer order: size_guard (CL
        // pre-check 256 MiB) -> require_bearer -> DefaultBodyLimit). No decompression
        // layer: ciphertext is incompressible, and it avoids a second decompression-bomb
        // surface; the limit equals the on-disk limit (AppState.max_backup_bytes).
        .nest(
            "/backups",
            Router::new()
                .route("/", post(api::upload).get(api::list))
                .route("/{id}", get(api::download).delete(api::delete))
                .layer(DefaultBodyLimit::max(state.max_backup_bytes))
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    auth::require_sync_bearer,
                ))
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    api::size_guard,
                )),
        )
        // SRP device authentication sub-routes (E2EE sync track, phase 1): challenge/verify
        // are Bearer-exempt (they are the login steps that obtain the token); register
        // requires an existing Bearer (bootstrap chain). Independent middleware stack
        // (outside the api-wide require_bearer), with a 64 KiB body limit — salt/verifier/
        // public values are all far smaller than that, guarding against abnormal payloads.
        .nest(
            "/auth",
            Router::new()
                .route(
                    "/register",
                    post(api::auth_register).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_bearer,
                    )),
                )
                .route("/challenge", post(api::auth_challenge))
                .route("/verify", post(api::auth_verify))
                // MT-IAM-001b enterprise SSO (the OIDC relying-party face):
                // both hops are Bearer-exempt — this IS the login. `login`
                // 302-redirects to the IdP, `callback` completes it.
                .route("/sso/login", get(api::sso_login))
                .route("/sso/callback", get(api::sso_callback))
                // Device registry of the login-awareness surface (PERSONA-
                // DEVALERT-001): Bearer-gated like /auth/register.
                .route(
                    "/devices",
                    get(api::auth_login_devices).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_bearer,
                    )),
                )
                .layer(DefaultBodyLimit::max(64 * 1024))
                // Peer-IP capture for the login-awareness ledger (matches
                // ConnectInfo first, X-Forwarded-For/X-Real-IP second).
                .layer(middleware::from_fn(api::peer_ip_guard)),
        )
        // Account system (M2): registration/login (passkey + SRP fallback), recovery
        // codes, device authorization. Account registration is unauthenticated; everything
        // else goes through require_account_bearer — static token / SRP short-lived token /
        // account session token (an account_sessions row, only on paths belonging to the
        // owning account; this is M2's token-consumer wiring, see the auth module).
        .nest(
            "/accounts",
            Router::new()
                .route("/register", post(api::register_account))
                // Account info + hosted X25519 public key (MT-003, DR-2): the public
                // key is one-shot immutable (org enrollment fingerprints anchor on it).
                .route(
                    "/{account_id}",
                    get(api::get_account).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_bearer,
                    )),
                )
                .route(
                    "/{account_id}/public-key",
                    put(api::set_account_public_key).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_bearer,
                    )),
                )
                // Passkey registration flow (public endpoints for WebAuthn ceremony)
                .route(
                    "/{account_id}/passkeys/create-options",
                    post(api::passkey_create_options),
                )
                .route(
                    "/{account_id}/passkeys/register",
                    post(api::passkey_register),
                )
                // First step of the passkey login ceremony (Bearer-exempt — this IS the login)
                .route(
                    "/{account_id}/passkeys/login-options",
                    post(api::passkey_login_options),
                )
                // SRP password fallback (scoped to account)
                .route(
                    "/{account_id}/srp/register",
                    post(api::account_srp_register).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_bearer,
                    )),
                )
                .route(
                    "/{account_id}/srp/challenge",
                    post(api::account_srp_challenge),
                )
                .route("/{account_id}/srp/verify", post(api::account_srp_verify))
                // Recovery codes
                .route(
                    "/{account_id}/recovery-codes",
                    post(api::generate_recovery_codes).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_bearer,
                    )),
                )
                .route(
                    "/{account_id}/recovery-codes/verify",
                    post(api::verify_recovery_code),
                )
                // Device management (account-scoped)
                .route(
                    "/{account_id}/devices",
                    post(api::authorize_device)
                        .get(api::list_account_devices)
                        .route_layer(middleware::from_fn_with_state(
                            state.clone(),
                            auth::require_account_bearer,
                        )),
                )
                .route(
                    "/{account_id}/devices/{device_id}",
                    delete(api::revoke_account_device).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_bearer,
                    )),
                )
                // Account sessions
                .route(
                    "/{account_id}/sessions",
                    post(api::create_account_session).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_bearer,
                    )),
                )
                // DR-10 server-side TOTP 2FA (MT-RT-001c): the enroll / verify /
                // disable / status half is account-keyed and requires the caller's
                // account to be the path's account (require_account_self_bearer —
                // a session token cannot enroll a second factor on another
                // account). The challenge half is anonymous: it is the second
                // factor of the login, carrying a single-use MFA ticket instead
                // of a Bearer, and is Bearer-exempt like `/srp/verify`.
                .route(
                    "/{account_id}/2fa",
                    get(api::totp_status).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_self_bearer,
                    )),
                )
                .route(
                    "/{account_id}/2fa/",
                    get(api::totp_status).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_self_bearer,
                    )),
                )
                .route(
                    "/{account_id}/2fa/totp/enroll",
                    post(api::totp_enroll).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_self_bearer,
                    )),
                )
                .route(
                    "/{account_id}/2fa/totp/verify",
                    post(api::totp_verify).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_self_bearer,
                    )),
                )
                .route(
                    "/{account_id}/2fa/totp/disable",
                    post(api::totp_disable).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_self_bearer,
                    )),
                )
                .route(
                    "/{account_id}/2fa/totp/challenge",
                    post(api::totp_challenge),
                )
                // DR-10 email-code 2FA (MT-RT-001d): same split as TOTP above —
                // enroll / verify / status are account-keyed and self-Bearer
                // gated; the challenge is anonymous (it carries the single-use
                // MFA ticket the SRP round issued) and Bearer-exempt.
                .route(
                    "/{account_id}/2fa/email",
                    get(api::email_status).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_self_bearer,
                    )),
                )
                .route(
                    "/{account_id}/2fa/email/enroll",
                    post(api::email_enroll).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_self_bearer,
                    )),
                )
                .route(
                    "/{account_id}/2fa/email/verify",
                    post(api::email_verify).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_self_bearer,
                    )),
                )
                .route(
                    "/{account_id}/2fa/email/challenge",
                    post(api::email_challenge),
                )
                // DR-10 YubiKey OTP 2FA (MT-RT-001e): same split again —
                // enroll / status are account-keyed and self-Bearer gated; the
                // challenge is anonymous (it carries the single-use MFA ticket
                // the SRP round issued) and Bearer-exempt.
                .route(
                    "/{account_id}/2fa/yubikey",
                    get(api::yubikey_status).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_self_bearer,
                    )),
                )
                .route(
                    "/{account_id}/2fa/yubikey/enroll",
                    post(api::yubikey_enroll).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_self_bearer,
                    )),
                )
                .route(
                    "/{account_id}/2fa/yubikey/challenge",
                    post(api::yubikey_challenge),
                )
                // DR-10 Duo Security 2FA (MT-RT-001e): same split — enroll /
                // status self-Bearer gated, challenge anonymous with the MFA
                // ticket.
                .route(
                    "/{account_id}/2fa/duo",
                    get(api::duo_status).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_self_bearer,
                    )),
                )
                .route(
                    "/{account_id}/2fa/duo/enroll",
                    post(api::duo_enroll).route_layer(middleware::from_fn_with_state(
                        state.clone(),
                        auth::require_account_self_bearer,
                    )),
                )
                .route("/{account_id}/2fa/duo/challenge", post(api::duo_challenge))
                .route(
                    "/{account_id}/sessions/{session_token}",
                    delete(api::revoke_account_session).route_layer(
                        middleware::from_fn_with_state(state.clone(), auth::require_account_bearer),
                    ),
                )
                .layer(DefaultBodyLimit::max(api::MAX_BODY_BYTES))
                // Peer-IP capture so account SRP logins land in the
                // login-awareness ledger too.
                .layer(middleware::from_fn(api::peer_ip_guard)),
        )
        .nest("/sync", sync_routes(state, true))
        // Temporary encrypted sharing (MT-COLLAB-001, DR-7): registered BEFORE
        // the api-wide require_bearer layer (like /nm) so the account session
        // tokens this account-keyed surface needs are not rejected by the
        // static-only gate. The authed CRUD face carries its own account bearer
        // gate (route_layer); the anonymous /sends/access/{id} delivery is
        // outside it by construction.
        .nest("/sends", sends_routes(state))
        // Emergency Access (MT-COLLAB-002, DR-8): the grantor/trustee state
        // machine + escrowed key envelope. Account-keyed on both ends, so the
        // nest sits behind the account bearer gate (static tokens carry no
        // account identity and are rejected), registered before the api-wide
        // static-only require_bearer layer.
        .nest(
            "/emergency-access",
            Router::new()
                .route(
                    "/",
                    post(api::create_emergency_access).get(api::list_emergency_access),
                )
                .route(
                    "/{id}",
                    get(api::get_emergency_access).delete(api::cancel_emergency_access),
                )
                .route("/{id}/accept", post(api::accept_emergency_access))
                .route("/{id}/confirm", post(api::confirm_emergency_access))
                .route("/{id}/initiate", post(api::initiate_emergency_access))
                .route("/{id}/approve", post(api::approve_emergency_access))
                .route("/{id}/reject", post(api::reject_emergency_access))
                .route("/{id}/release", post(api::release_emergency_access))
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    auth::require_emergency_bearer,
                ))
                .layer(DefaultBodyLimit::max(64 * 1024)),
        )
        // Real-time notification hub (MT-RT-001a, DR-9): the ticket issuer is
        // account-keyed and the WebSocket upgrade also admits a ticket, so the
        // nest registers before the api-wide static-only require_bearer layer
        // and carries its own gate (like /sends and /emergency-access).
        .nest("/notifications", api::notifications_routes(state))
        // Organization management (ORG-002, DR-2/DR-3): org CRUD + two-step
        // zero-knowledge enrollment. Account-keyed surface — the whole nest
        // sits behind require_org_bearer, which derives the caller's
        // AccountId from the winning token (static tokens carry no account
        // identity and are rejected).
        .nest(
            "/orgs",
            Router::new()
                .route("/", post(api::create_org).get(api::list_my_orgs))
                .route(
                    "/{org_id}",
                    get(api::get_org)
                        .patch(api::update_org)
                        .delete(api::delete_org),
                )
                .route(
                    "/{org_id}/members",
                    get(api::org_list_members).post(api::org_invite_member),
                )
                .route("/{org_id}/members/accept", post(api::org_accept_invite))
                .route("/{org_id}/key-envelope", get(api::org_get_my_key_envelope))
                .route(
                    "/{org_id}/members/{account_id}",
                    patch(api::org_update_member_role).delete(api::org_remove_member),
                )
                .route(
                    "/{org_id}/members/{account_id}/confirm",
                    put(api::org_confirm_member),
                )
                // ORG-003: collections + RBAC grants.
                .route(
                    "/{org_id}/collections",
                    post(api::org_create_collection).get(api::org_list_collections),
                )
                .route(
                    "/{org_id}/collections/{collection_id}",
                    patch(api::org_update_collection).delete(api::org_delete_collection),
                )
                .route(
                    "/{org_id}/collections/{collection_id}/access",
                    get(api::org_list_collection_access).put(api::org_set_collection_access),
                )
                // ORG-003: groups (batch authorization units).
                .route(
                    "/{org_id}/groups",
                    post(api::org_create_group).get(api::org_list_groups),
                )
                .route(
                    "/{org_id}/groups/{group_id}",
                    patch(api::org_update_group).delete(api::org_delete_group),
                )
                .route(
                    "/{org_id}/groups/{group_id}/members",
                    get(api::org_list_group_members).put(api::org_set_group_members),
                )
                // ORG-003: policies + the org audit stream.
                .route("/{org_id}/policies", get(api::org_list_policies))
                .route("/{org_id}/policies/{policy_key}", put(api::org_set_policy))
                .route("/{org_id}/events", get(api::org_list_events))
                // ORG-004 (DR-6): assisted password reset escrow.
                .route(
                    "/{org_id}/members/reset-password-key",
                    put(api::org_escrow_reset_key).delete(api::org_withdraw_reset_key),
                )
                .route(
                    "/{org_id}/members/{account_id}/reset-password",
                    post(api::org_perform_password_reset),
                )
                // ORG-004 (DR-11): org attachments + recycle bin. The upload
                // route overrides the nest's 64 KiB body limit with the
                // per-file cap; the handler's stream counter is the backstop.
                .route(
                    "/{org_id}/attachments",
                    post(api::org_upload_attachment)
                        .route_layer(DefaultBodyLimit::max(api::MAX_ATTACHMENT_BYTES))
                        .get(api::org_list_attachments),
                )
                .route(
                    "/{org_id}/attachments/{attachment_id}/download",
                    get(api::org_download_attachment),
                )
                .route(
                    "/{org_id}/attachments/{attachment_id}",
                    delete(api::org_trash_attachment),
                )
                .route(
                    "/{org_id}/attachments/{attachment_id}/restore",
                    post(api::org_restore_attachment),
                )
                .route(
                    "/{org_id}/attachments/{attachment_id}/purge",
                    delete(api::org_purge_attachment),
                )
                // DR-11 org machine API keys (MT-RT-001f): the management
                // side is confirmed owner/admin only (a human Bearer) — a
                // machine key never creates or rotates other machine keys.
                // The `client_secret` is returned exactly once, on create and
                // rotate; list is metadata only.
                .route(
                    "/{org_id}/api-keys",
                    post(api::org_create_api_key).get(api::org_list_api_keys),
                )
                .route(
                    "/{org_id}/api-keys/{key_id}/rotate",
                    post(api::org_rotate_api_key),
                )
                .route(
                    "/{org_id}/api-keys/{key_id}/revoke",
                    post(api::org_revoke_api_key),
                )
                // MT-IAM-001a SCIM token management: confirmed owner/admin
                // only (a human Bearer), like the machine api keys. The bearer
                // plaintext is returned exactly once, on create and rotate;
                // list is metadata only.
                .route(
                    "/{org_id}/scim-tokens",
                    post(api::org_create_scim_token).get(api::org_list_scim_tokens),
                )
                .route(
                    "/{org_id}/scim-tokens/{token_id}/rotate",
                    post(api::org_rotate_scim_token),
                )
                .route(
                    "/{org_id}/scim-tokens/{token_id}/revoke",
                    post(api::org_revoke_scim_token),
                )
                // MT-IAM-001b SSO group mapping: owner/admin CRUD. The sync
                // itself runs inside the SSO callback, not through this
                // surface; PATCH/DELETE address a row by
                // `?idp_group=..&collection_id=..` because IdP group names
                // are arbitrary text.
                .route(
                    "/{org_id}/sso-mappings",
                    get(api::list_sso_mappings)
                        .post(api::create_sso_mapping)
                        .patch(api::update_sso_mapping)
                        .delete(api::delete_sso_mapping),
                )
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    auth::require_org_bearer,
                ))
                .layer(DefaultBodyLimit::max(64 * 1024))
                // DR-11 machine rail (MT-RT-001f): the scoped automation
                // subset, authenticated by `X-Org-Api-Key` instead of a human
                // Bearer. Registered AFTER the nest's `require_org_bearer`
                // route_layer so these routes never pass through it — the
                // machine gate is its own layer on the merged router. A machine
                // key never reaches envelopes, vault content or the org key,
                // because those routes are not on this rail at all.
                .merge(org_machine_routes(state)),
        )
        // Instance admin surface (ADMIN-001, DR-4): overview, tenant/org
        // quota & suspension, user governance (lock/revoke/devices), instance
        // registration policies, Super-Admin grants, login-watch ledger, and
        // audit search/export. The whole nest sits behind require_admin_bearer
        // (dual-rail: PERSONA_ADMIN_TOKEN or OIDC/Passkey Super-Admin); high-risk
        // operations additionally demand step-up via check_admin_reauth.
        .nest(
            "/admin",
            Router::new()
                .route("/overview", get(api::admin_overview))
                .route("/orgs", get(api::admin_list_orgs))
                .route("/orgs/{org_id}/quota", patch(api::admin_update_org_quota))
                .route(
                    "/orgs/{org_id}/decommission",
                    post(api::admin_decommission_org),
                )
                .route("/orgs/{org_id}/{action}", post(api::admin_set_org_status))
                .route("/users", get(api::admin_list_users))
                .route(
                    "/users/{account_id}/sessions",
                    delete(api::admin_revoke_user_sessions),
                )
                .route(
                    "/users/{account_id}/devices",
                    get(api::admin_list_user_devices),
                )
                .route(
                    "/users/{account_id}/devices/{device_id}/revoke",
                    post(api::admin_revoke_user_device),
                )
                .route(
                    "/users/{account_id}/{action}",
                    post(api::admin_set_user_status),
                )
                .route("/policies", get(api::admin_get_policies))
                .route(
                    "/policies/{policy_key}",
                    patch(api::admin_update_policy).put(api::admin_update_policy),
                )
                .route("/super-admins", get(api::admin_list_super_admins))
                .route(
                    "/super-admins/{account_id}",
                    put(api::admin_grant_super_admin).delete(api::admin_revoke_super_admin),
                )
                .route("/login-watch", get(api::admin_login_watch))
                .route("/audit", get(api::admin_audit_search))
                .route("/audit/export", get(api::admin_audit_export))
                .route("/org-events", get(api::admin_org_events_search))
                .route("/org-events/export", get(api::admin_org_events_export))
                .route("/compliance/matrix", get(api::admin_compliance_matrix))
                .route("/diagnostics", get(api::admin_diagnostics))
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    auth::require_admin_bearer,
                ))
                .layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .nest("/pairing", pairing_routes())
        // DR-11 favicon privacy proxy (MT-RT-001f): the client asks the server
        // for a site's icon so it never has to contact the target itself (that
        // would leak browse targets). The server fetches, caches, and refuses
        // any internal/reserved answer — including through a redirect. This
        // nest is bearer-free like the OIDC discovery documents: an icon is
        // public metadata, so the guards are the SSRF chain and the per-caller
        // fetch budget rather than authentication.
        .nest(
            "/icons",
            Router::new()
                .route("/{domain}/icon.png", get(api::icons_proxy_icon))
                // The per-caller fetch budget is keyed on the caller's peer IP,
                // so the guard that inserts it runs here (outermost).
                .layer(middleware::from_fn(api::peer_ip_guard)),
        )
        // OIDC management face (单3): the desktop's pending-authorization
        // queue + approval decisions + the client review toggle. Carries its
        // own require_bearer layer (below the api-wide one, which only wraps
        // the routes registered before it).
        .nest("/oidc", api::oidc_management_routes(state))
}

/// The DR-11 machine rail (MT-RT-001f): the scoped subset of the org
/// management surface reachable with `X-Org-Api-Key`. Merged into the `/orgs`
/// nest after its human `require_org_bearer` layer, so these routes are gated
/// only by [`auth::require_org_machine_bearer`]; the handlers enforce each
/// endpoint's scope. There is deliberately no route here for key envelopes,
/// attachments, vault content or the org keys themselves.
#[cfg(feature = "full")]
fn org_machine_routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route(
            "/{org_id}/machine/members",
            get(api::org_machine_list_members).post(api::org_machine_invite_member),
        )
        .route(
            "/{org_id}/machine/collections",
            get(api::org_machine_list_collections).post(api::org_machine_create_collection),
        )
        .route(
            "/{org_id}/machine/collections/{collection_id}",
            patch(api::org_machine_update_collection).delete(api::org_machine_delete_collection),
        )
        .route(
            "/{org_id}/machine/groups",
            get(api::org_machine_list_groups).post(api::org_machine_create_group),
        )
        .route(
            "/{org_id}/machine/groups/{group_id}",
            patch(api::org_machine_update_group).delete(api::org_machine_delete_group),
        )
        .route(
            "/{org_id}/machine/groups/{group_id}/members",
            get(api::org_machine_list_group_members).put(api::org_machine_set_group_members),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_org_machine_bearer,
        ))
        .layer(DefaultBodyLimit::max(64 * 1024))
}

/// E2EE sync sub-routes (phase 2 batch 3, E2EE_SYNC_DESIGN §5/§6): ciphertext relay +
/// device/envelope registration. Independent middleware stack (outside the api-wide
/// require_bearer): no decompression layer (ciphertext is incompressible, and this avoids
/// a second decompression-bomb surface); body limit follows the events wire limit of
/// 1 MiB — credential ciphertext is KB-sized, so 500 per batch is enough (attachments go
/// through the backup channel, a §11 v2 topic).
fn sync_routes(state: &AppState, scoped: bool) -> Router<AppState> {
    let routes = Router::new()
        .route(
            "/devices",
            post(api::sync_register_device).get(api::sync_list_devices),
        )
        .route("/devices/{id}", delete(api::sync_delete_device))
        .route("/devices/remark", put(api::sync_put_device_remark))
        .route(
            "/group-keys",
            get(api::sync_get_group_keys).put(api::sync_put_group_key),
        )
        .route("/group-key/rotate-begin", post(api::sync_rotate_begin))
        .route("/oplog", post(api::sync_push).get(api::sync_pull))
        .route(
            "/snapshot",
            put(api::sync_put_snapshot).get(api::sync_get_snapshot),
        )
        .route("/status", get(api::sync_status))
        .layer(DefaultBodyLimit::max(api::MAX_BODY_BYTES));
    // MT-002: the full server resolves the request's VaultScope from the
    // authenticated identity (static/SRP/account-session Bearer); the relay has
    // no account tables, so every relay request lands in the legacy bucket.
    #[cfg(feature = "full")]
    if scoped {
        return routes.layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_sync_bearer,
        ));
    }
    let _ = scoped;
    routes
        .layer(middleware::from_fn(auth::legacy_vault_scope))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_bearer,
        ))
}

/// Number matching authorization routes (docs/design/number-matching.md): challenge
/// ledger + verify-key enrollment + anti-bombing throttle + panic alert fan-out.
/// Bearer-gated like the sync routes — verification and throttling key on a device
/// identity, unlike the account-less pairing relay. No decompression layer (payloads
/// are small sealed blobs); 64 KiB body limit is far above any legitimate challenge.
#[cfg(feature = "full")]
fn nm_routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/pubkey", put(api::nm_enroll_key))
        .route("/challenges", post(api::nm_create))
        .route("/challenges/inbox", get(api::nm_inbox))
        .route("/challenges/{txid}/response", post(api::nm_submit_response))
        .route("/challenges/{txid}", get(api::nm_challenge_status))
        .route("/alerts", get(api::nm_alerts))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_bearer,
        ))
}

/// Temporary encrypted sharing (MT-COLLAB-001, DR-7): the authed CRUD face under
/// `/sends` (bearer-gated — Sends are account-owned) plus the anonymous
/// `/sends/access/{id}` delivery, which by construction sits outside that gate.
/// The two are separate nests so the anonymous route can never be reached
/// through the bearer layer, and so `/sends/access/{id}` is matched before the
/// `/{id}` CRUD routes.
#[cfg(feature = "full")]
fn sends_routes(state: &AppState) -> Router<AppState> {
    // The authed CRUD face: Sends are account-owned, so the whole surface
    // sits behind the account bearer gate (static tokens carry no account
    // identity and are rejected, like every other failure). `route_layer`
    // applies to the routes registered above it — the anonymous `/access`
    // face below is registered after, so it stays bearer-free.
    let authed = Router::new()
        .route("/", post(api::create_send).get(api::list_sends))
        // The upload route overrides the nest's body limit with the per-file
        // cap; the handler's stream counter is the backstop.
        .route(
            "/file",
            post(api::upload_send_file)
                .route_layer(DefaultBodyLimit::max(api::MAX_SEND_FILE_BYTES)),
        )
        .route(
            "/{id}",
            get(api::get_send)
                .patch(api::update_send)
                .delete(api::delete_send),
        )
        .route("/{id}/disable", post(api::set_send_disabled))
        .layer(DefaultBodyLimit::max(api::MAX_BODY_BYTES))
        // The peer-IP guard runs last (outermost) so the authed face carries
        // the extension the login-awareness ledger reads.
        .layer(middleware::from_fn(api::peer_ip_guard))
        // Bearer gate for the authed face only.
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_send_bearer,
        ));

    // The anonymous / password-gated delivery face: the link id is the only
    // credential. It carries NO bearer gate at all — the api-wide layer
    // above does not cover this nest (registered after it). The silence
    // guard below handles throttling; the peer-IP guard feeds it.
    let access = Router::new()
        .route("/{id}", post(api::access_send))
        .layer(DefaultBodyLimit::max(api::MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            api::send_access_silence_guard,
        ))
        .layer(middleware::from_fn(api::peer_ip_guard));

    Router::new().merge(authed).nest("/access", access)
}

/// Sync-group pairing relay (S1, docs/sync-group-mode.md): an account-less mailbox with
/// no Bearer (the pairing peers by definition have no shared credentials yet); the payload
/// is a client-encrypted protocol message (SRP public message + AEAD ciphertext), so the
/// relay is zero-knowledge. TTL/queue limits/payload limits are enforced in the handlers.
fn pairing_routes() -> Router<AppState> {
    Router::new()
        .route("/sessions", post(api::pairing_create_session))
        .route(
            "/sessions/{id}",
            get(api::pairing_session_info).delete(api::pairing_delete_session),
        )
        .route(
            "/sessions/{id}/messages/to-host",
            post(api::pairing_post_to_host).get(api::pairing_take_to_host),
        )
        .route(
            "/sessions/{id}/messages/to-guest",
            post(api::pairing_post_to_guest).get(api::pairing_take_to_guest),
        )
        .layer(DefaultBodyLimit::max(api::MAX_BODY_BYTES))
}

/// Top level (a later `.layer` is the outer one): track_metrics is attached inside
/// CORS — preflight OPTIONS short-circuits in CORS and is not counted; Router::layer runs
/// after routing, so MatchedPath is available. The fallback is wrapped by the same layer,
/// so a 404 without MatchedPath naturally counts as "unmatched" (405 passes through no
/// layer at all — a bounded omission).
fn with_base(api: Router<AppState>, root_face: Router<AppState>, state: AppState) -> Router {
    Router::new()
        .route("/", get(root))
        .route("/health", get(health_check))
        .route("/metrics", get(metrics_handler))
        .nest("/api/v1", api)
        // Root-level extra routes (the OIDC browser face + discovery):
        // merged BEFORE the fallback/layers so they are matched normally
        // and inherit the metrics/CORS stack like everything else.
        .merge(root_face)
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(state.clone(), track_metrics))
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(state)
}

/// Request counting: the route template is the label (falls back to "unmatched" when no
/// MatchedPath exists), accumulated by the actual status code after `next.run()`.
async fn track_metrics(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", |matched| matched.as_str())
        .to_owned();
    let response = next.run(request).await;
    state
        .metrics
        .record_http(method.as_str(), &route, response.status().as_u16());
    response
}

/// GET /metrics: Prometheus text, unauthenticated (standard scraper practice, registered in THREAT_MODEL).
async fn metrics_handler(State(state): State<AppState>) -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        state.metrics.render(),
    )
        .into_response()
}

/// 404 fallback response body. No counting needed here: the fallback is also wrapped by
/// Router::layer, and track_metrics finds no MatchedPath so it naturally lands on "unmatched".
async fn not_found() -> impl IntoResponse {
    api::ApiError::not_found()
}

async fn root() -> &'static str {
    "Persona Server"
}

async fn health_check() -> &'static str {
    "OK"
}

#[cfg(all(test, feature = "full"))]
pub(crate) mod test_support {
    use super::*;
    use axum::http::{Request as HttpRequest, StatusCode};
    use tower::ServiceExt as _;

    pub(crate) async fn setup(token: Option<&str>) -> (Router, AppState) {
        let app_state = state::test_state(token).await;
        (build_router(app_state.clone()), app_state)
    }

    /// Retention-policy test harness: a test stand-in for `PERSONA_SERVER_*_RETENTION_DAYS`
    /// (0 = no cleanup).
    pub(crate) async fn setup_with_retention(
        token: Option<&str>,
        oplog_days: u32,
        events_days: u32,
    ) -> (Router, AppState) {
        let app_state = state::test_state(token)
            .await
            .with_retention_settings(oplog_days, events_days);
        (build_router(app_state.clone()), app_state)
    }

    /// Backup-endpoint test harness: multi-device token spec + tempdir backup directory + a
    /// shrinkable byte limit (generating the real 256 MiB limit per test is not practical).
    /// The caller owns the TempDir (the Router only stores the path, and dropping the dir
    /// wipes it).
    pub(crate) async fn setup_with_backups(
        spec: &str,
        max_versions: usize,
        max_backup_bytes: usize,
    ) -> (Router, AppState, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let mut app_state = AppState::new(
            state::test_pool().await,
            Some(crate::auth::AuthTokens::parse(spec).unwrap()),
            std::sync::Arc::new(crate::metrics::Metrics::new(0)),
        )
        .with_backup_settings(dir.path().to_path_buf(), max_versions);
        app_state.max_backup_bytes = max_backup_bytes;
        (build_router(app_state.clone()), app_state, dir)
    }

    pub(crate) async fn send(
        router: Router,
        request: HttpRequest<String>,
    ) -> (StatusCode, serde_json::Value) {
        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        // Plain-text endpoints (/, /health) parse to Null; JSON endpoint cases all assert
        // specific fields, so an unexpectedly non-JSON response shows up as Null and fails.
        let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    /// Binary response (backup download): returns status code + full body bytes.
    pub(crate) async fn send_binary(
        router: Router,
        request: HttpRequest<axum::body::Body>,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, headers, body)
    }

    pub(crate) fn request(
        method: &str,
        uri: &str,
        authorization: Option<&str>,
        content_type: Option<&str>,
        body: &str,
    ) -> HttpRequest<String> {
        let mut builder = HttpRequest::builder().method(method).uri(uri);
        if let Some(auth) = authorization {
            builder = builder.header("authorization", auth);
        }
        if let Some(content_type) = content_type {
            builder = builder.header("content-type", content_type);
        }
        builder.body(body.to_owned()).unwrap()
    }

    pub(crate) fn post_events(body: &str, token: Option<&str>) -> HttpRequest<String> {
        request(
            "POST",
            "/api/v1/events",
            token.map(|t| format!("Bearer {t}")).as_deref(),
            Some("application/json"),
            body,
        )
    }

    pub(crate) fn get_events(uri: &str, token: &str) -> HttpRequest<String> {
        request("GET", uri, Some(&format!("Bearer {token}")), None, "")
    }

    pub(crate) fn post_backup(body: &str, token: &str) -> HttpRequest<String> {
        request(
            "POST",
            "/api/v1/backups",
            Some(&format!("Bearer {token}")),
            Some("application/octet-stream"),
            body,
        )
    }

    pub(crate) fn get_backups(uri: &str, token: &str) -> HttpRequest<String> {
        request("GET", uri, Some(&format!("Bearer {token}")), None, "")
    }

    pub(crate) fn delete_backup(id: &str, token: &str) -> HttpRequest<String> {
        request(
            "DELETE",
            &format!("/api/v1/backups/{id}"),
            Some(&format!("Bearer {token}")),
            None,
            "",
        )
    }

    /// Downloads use the binary response (send_binary asserts bytes and ETag).
    pub(crate) fn get_backup_download(id: &str, token: &str) -> HttpRequest<axum::body::Body> {
        HttpRequest::builder()
            .method("GET")
            .uri(format!("/api/v1/backups/{id}"))
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap()
    }

    /// A single valid event as JSON.
    pub(crate) fn event_json(id: &str, action: &str) -> String {
        format!(
            r#"{{"id":"{id}","action":"{action}","resource_type":"user","success":true,"timestamp":"2026-01-01T00:00:00Z"}}"#
        )
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::test_support::*;
    use super::{build_relay_router, state};
    use tower::ServiceExt as _;

    const TOKEN: &str = "test-token";

    #[tokio::test]
    async fn root_responds_with_server_name() {
        let (router, _) = setup(None).await;
        let (status, _) = send(router, request("GET", "/", None, None, "")).await;
        assert!(status.is_success());
    }

    #[tokio::test]
    async fn health_check_responds_with_ok() {
        let (router, _) = setup(None).await;
        let (status, body) = send(router, request("GET", "/health", None, None, "")).await;
        assert!(status.is_success());
        assert_eq!(body, serde_json::Value::Null); // plain text, not JSON
    }

    #[tokio::test]
    async fn root_and_health_require_no_auth() {
        let (router, _) = setup(Some(TOKEN)).await;
        for uri in ["/", "/health"] {
            let (status, _) = send(router.clone(), request("GET", uri, None, None, "")).await;
            assert!(status.is_success(), "{uri} should not require auth");
        }
    }

    #[tokio::test]
    async fn api_disabled_returns_503_when_token_unset() {
        let (router, _) = setup(None).await;
        let (post_status, post_body) = send(
            router.clone(),
            post_events(&event_json("e1", "login"), None),
        )
        .await;
        assert_eq!(post_status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(post_body["error"]["code"], "api_disabled");

        let (get_status, get_body) = send(router, get_events("/api/v1/events", "whatever")).await;
        assert_eq!(get_status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(get_body["error"]["code"], "api_disabled");
    }

    #[tokio::test]
    async fn api_disabled_takes_precedence_over_bad_credentials() {
        let (router, _) = setup(None).await;
        let (status, body) = send(
            router,
            post_events(&event_json("e1", "login"), Some("wrong")),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"]["code"], "api_disabled");
    }

    #[tokio::test]
    async fn missing_authorization_returns_401_with_www_authenticate() {
        let (router, _) = setup(Some(TOKEN)).await;
        let response = router
            .oneshot(request(
                "POST",
                "/api/v1/events",
                None,
                Some("application/json"),
                &event_json("e1", "login"),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(
            response
                .headers()
                .get("www-authenticate")
                .and_then(|v| v.to_str().ok()),
            Some("Bearer")
        );
    }

    #[tokio::test]
    async fn wrong_token_returns_401() {
        let (router, _) = setup(Some(TOKEN)).await;
        let (status, body) = send(
            router,
            post_events(&event_json("e1", "login"), Some("wrong")),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"]["code"], "unauthorized");
    }

    #[tokio::test]
    async fn correct_token_allows_ingest_and_query() {
        let (router, app_state) = setup(Some(TOKEN)).await;
        let body = format!(r#"{{"events":[{}]}}"#, event_json("e1", "login"));
        let (status, body) = send(router.clone(), post_events(&body, Some(TOKEN))).await;
        assert_eq!(status, axum::http::StatusCode::ACCEPTED);
        assert_eq!(body["accepted"], 1);
        assert_eq!(body["duplicates"], 0);

        let (status, body) = send(router, get_events("/api/v1/events", TOKEN)).await;
        assert!(status.is_success());
        assert_eq!(body["events"].as_array().unwrap().len(), 1);
        assert_eq!(body["events"][0]["action"], "login");

        // Counter linkage (/metrics rendering was wired in a later commit)
        let (_, ingested, duplicates, rejected, _, _) = app_state.metrics.snapshot();
        assert_eq!((ingested, duplicates, rejected), (1, 0, 0));
    }

    #[tokio::test]
    async fn metrics_endpoint_is_public_and_prometheus_shaped() {
        let (router, _) = setup(Some(TOKEN)).await;
        let response = router
            .oneshot(request("GET", "/metrics", None, None, ""))
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(text.contains("# TYPE http_requests_total counter"));
        assert!(text.contains("# TYPE persona_events_ingested_total counter"));
    }

    #[tokio::test]
    async fn http_counters_use_route_templates_and_fallback_counts_404() {
        let (router, app_state) = setup(Some(TOKEN)).await;
        // Hits the route table: the label is the route template, not the actual path with query string
        let (status, _) = send(router.clone(), get_events("/api/v1/events?limit=1", TOKEN)).await;
        assert!(status.is_success());
        // Outside the route table -> the fallback counts "unmatched"
        let (status, body) = send(router, request("GET", "/nope", None, None, "")).await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        assert_eq!(body["error"]["code"], "not_found");

        let (http, _, _, _, _, _) = app_state.metrics.snapshot();
        assert!(http.contains(&("GET".to_owned(), "/api/v1/events".to_owned(), 200, 1)));
        assert!(http.contains(&("GET".to_owned(), "unmatched".to_owned(), 404, 1)));
    }

    #[tokio::test]
    async fn event_counters_flow_into_render() {
        let (router, app_state) = setup(Some(TOKEN)).await;
        let body = format!(r#"{{"events":[{}]}}"#, event_json("e1", "login"));
        let (status, _) = send(router, post_events(&body, Some(TOKEN))).await;
        assert_eq!(status, axum::http::StatusCode::ACCEPTED);

        let rendered = app_state.metrics.render();
        assert!(rendered.contains("persona_events_ingested_total 1"));
        assert!(rendered.contains("persona_events_duplicates_total 0"));
        assert!(rendered.contains("process_uptime_seconds"));
    }

    // -------------------------------------------------------------------
    // persona-relay route whitelist (deliverable 3): the sync/pairing surfaces are
    // present, every other API surface is entirely absent; the baseline endpoints
    // (/, /health, /metrics) and the Bearer gate are unchanged.
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn relay_router_serves_only_sync_and_pairing_surfaces() {
        let app_state = state::test_state(Some(TOKEN)).await;
        let router = build_relay_router(app_state);

        // Baseline endpoints are present (monitoring probes unchanged)
        for uri in ["/", "/health", "/metrics"] {
            let (status, _) = send(router.clone(), request("GET", uri, None, None, "")).await;
            assert!(status.is_success(), "relay must keep serving {uri}");
        }

        // The sync surface is reachable (Bearer token + empty db -> head_seq 0)
        let (status, body) = send(
            router.clone(),
            request(
                "GET",
                "/api/v1/sync/status",
                Some(&format!("Bearer {TOKEN}")),
                None,
                "",
            ),
        )
        .await;
        assert!(status.is_success(), "relay must serve /api/v1/sync/status");
        assert_eq!(body["head_seq"], 0);

        // Non-relay surfaces are entirely absent (404 fallback) — accounts/events/backups/
        // auth are the full persona-server surface; the relay is a dumb relay and never exposes them.
        for uri in [
            "/api/v1/accounts",
            "/api/v1/accounts/register",
            "/api/v1/events",
            "/api/v1/backups",
            "/api/v1/auth/challenge",
        ] {
            let (status, body) = send(
                router.clone(),
                request("GET", uri, Some(&format!("Bearer {TOKEN}")), None, ""),
            )
            .await;
            assert_eq!(
                status,
                axum::http::StatusCode::NOT_FOUND,
                "{uri} must be absent on the relay router"
            );
            assert_eq!(body["error"]["code"], "not_found");
        }
    }

    #[tokio::test]
    async fn relay_router_requires_bearer_on_sync_surfaces() {
        let app_state = state::test_state(Some(TOKEN)).await;
        let router = build_relay_router(app_state);
        let (status, body) = send(
            router,
            request("GET", "/api/v1/sync/status", None, None, ""),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"]["code"], "unauthorized");
    }
}
