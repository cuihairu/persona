# Multi-Tenant, Organizations & Enterprise Admin Design (Stage 0)

> **English** | [中文](https://github.com/cuihairu/persona/blob/main/docs/MULTI_TENANT_ORG_DESIGN.zh.md)

> Status: **Design Draft (Stage 0 — Planned, 2026-12-18)**. This document supersedes the prior "multi-user vaults out of scope" boundary for the server/organization track, aligning Persona's server and client architecture with Vaultwarden-style multi-tenancy, Family/Team/Company Organizations, RBAC, and a **standalone `admin/` Enterprise Console**.
>
> Related documents: [`BOUNDARY.md`](https://github.com/cuihairu/persona/blob/main/BOUNDARY.md), [`SELF_HOST_SERVER.md`](./SELF_HOST_SERVER.md), [`E2EE_SYNC_DESIGN.md`](./E2EE_SYNC_DESIGN.md), [`KEY_HIERARCHY.md`](./KEY_HIERARCHY.md), [`FEATURE_GAP_ANALYSIS.md`](https://github.com/cuihairu/persona/blob/main/docs/FEATURE_GAP_ANALYSIS.md).

## 1. Goals & Positioning

1. **Preserve local-first zero-knowledge defaults**: Single-user local mode remains fully functional with zero server dependency. Multi-tenancy and Organizations are opt-in on the server track.
2. **True multi-tenant isolation**: Multiple independent users, families, and companies can safely share one `persona-server` instance without cross-tenant data leakage, cursor collisions, or backup mixing.
3. **Vaultwarden-grade organization & sharing**: Support `family`, `team`, and `enterprise` organizations, Collections, department Groups, RBAC roles, collection-level permissions (`read_only`, `hide_passwords`, `manage`), org policies, and org audit logs — while keeping Persona's zero-knowledge E2EE guarantees.
4. **Enterprise-grade standalone `admin/` console**: Implement instance/tenant governance in a **dedicated `admin/` directory** (independent from `server/`'s `/sync` data plane and `desktop/`'s personal vault UI), capable of scaling to enterprise deployments (SSO/OIDC admin auth, RBAC, SIEM audit export, quotas, SCIM/directory sync, compliance reporting).

## 2. Decision Records

### DR-1 Multi-Tenant Vault Isolation (Prerequisite)

Currently (`0004_sync.sql`, `0002_create_backups.sql`), `sync_devices`, `sync_group_keys`, `sync_oplog`, `sync_snapshot`, and `backups` are global single-tenant tables.

- **Vault scoping**: Every sync/backup record is scoped by `(vault_type, vault_id)` where `vault_type ∈ {'personal', 'org'}` and `vault_id` is `account_id` (for personal vaults) or `org_id` (for organization vaults).
- **Cursor isolation**: `sync_oplog` queries and `sync_status` compute `head_seq` and deltas strictly within `(vault_type, vault_id)`.
- **Authorization enforcement**: Every `/api/v1/sync/*` and `/api/v1/backups/*` request authenticates via `require_account_bearer` (or scoped device/session token) and verifies membership + permission for the target `(vault_type, vault_id)` before touching any row.
- **Relay compatibility**: `persona-relay` remains a minimal encrypted courier; multi-tenant scoping headers/tokens still apply without exposing plaintext.

### DR-2 Zero-Knowledge Organization Key Hierarchy

Reuses Persona's X25519 envelope primitive (`persona-dev-env-1` in `core/src/sync/envelope.rs`):

- **Account Asymmetric Keypair**: Each `account` owns an X25519 public key stored in `accounts.public_key` (and an Ed25519 signing/verification key if needed for invite attestation). The corresponding private key is encrypted under the user's master key and stored in their personal vault/devices — **the server never sees private keys**.
- **Organization Key (`org_key` + `epoch`)**: Each organization generates a 256-bit symmetric `org_key` on creation, versioned by `epoch` (starting at `1`).
- **Two-Step Member Onboarding (anti-MITM)**:
  1. **Invite & Accept (`invited` → `accepted`)**: An Owner/Admin creates an invitation; the invitee accepts and confirms/publishes their `accounts.public_key` (and fingerprint).
  2. **Confirm & Seal (`accepted` → `confirmed`)**: An Owner/Admin verifies the invitee's key fingerprint out-of-band (or via verified directory/OIDC claim) and seals `org_key` into `org_members.key_envelope` using the invitee's X25519 public key.
- **Revocation & Forward Secrecy**: Removing/revoking a member triggers `org_key` rotation (`epoch + 1`), re-sealing envelopes only for remaining `confirmed` members.

### DR-3 Organization, Collection, Group & RBAC Model

Aligned with Vaultwarden's three-tier collaboration model:

| Concept             | Purpose                                                           | Notes                                                                                                                              |
| ------------------- | ----------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `organizations`     | Tenant unit (`family`, `team`, `enterprise`)                      | Carries `tier`, `status` (`active`/`suspended`), `seats_limit`, `collections_limit`, `storage_quota_bytes`                         |
| `org_members`       | Membership & role (`owner`, `admin`, `manager`, `user`, `custom`) | Stores `status` (`invited`/`accepted`/`confirmed`/`revoked`), `key_envelope`, `epoch`, and optional custom permission bitmask/JSON |
| `collections`       | Shared credential containers within an org                        | Scoped by `org_id`; encrypted metadata or org-key-wrapped name                                                                     |
| `org_groups`        | Department/team groups (e.g., `engineering`, `finance`)           | Enterprise/team feature for scalable permission assignment                                                                         |
| `collection_access` | Grants a member or group access to a collection                   | `permission ∈ {'read_only', 'hide_passwords', 'manage'}`                                                                           |
| `org_policies`      | Org-wide security policies                                        | `require_passkey_or_2fa`, `disable_personal_export`, `min_password_strength`, `session_timeout_mins`                               |
| `org_events`        | Organization-scoped audit log                                     | Member invite/confirm/revoke, role change, collection access change, key rotation, policy update                                   |

- **Enforcement in `core/src/authz.rs`**: `hide_passwords` maps directly to Persona's existing reveal/copy vs. autofill distinction (`AuthzAction::RevealSecret` / `CopySecret` denied while `Autofill` allowed).

### DR-4 Standalone `admin/` Enterprise Console

`admin/` lives in its own top-level monorepo directory (separate from `server/` and `desktop/`):

- **Why standalone**:
  1. **Security & CSP isolation**: Admin UI/BFF has stricter CSP, separate auth session lifecycle, and zero shared runtime bundle with user-facing sync endpoints.
  2. **Enterprise scale**: Supports rich data tables, multi-tenant quota charts, SIEM audit log filtering/export, SCIM/OIDC directory diagnostics, and bulk user/org operations without bloating `server` binary or `desktop` app.
- **Architecture**:
  - Frontend: `admin/` (React + TypeScript + Vite, pnpm workspace member `persona-admin`), communicating with `server/`'s `/api/v1/admin/*` and `/api/v1/orgs/*` management APIs (optionally via an admin BFF/reverse-proxy route).
  - Authentication: Instance Super-Admin auth via `ADMIN_TOKEN` (bootstrapping / break-glass) and Enterprise OIDC/Passkey Admin SSO with mandatory step-up re-auth for destructive actions.
- **Enterprise capabilities in `admin/`**:
  1. **Instance & Tenant Overview**: Active accounts, orgs by tier, storage/backup usage, oplog throughput, license/quota alerts.
  2. **Organization & Quota Management**: Create/suspend/delete orgs, adjust seat/collection/storage quotas, inspect org health & key rotation epoch.
  3. **User & Directory Governance**: User search, invite-only / domain-allowlist registration policy, suspend/unlock/force-revoke sessions, SCIM/OIDC directory sync status.
  4. **Security & Compliance Center**: Instance-wide & per-org audit log explorer (`org_events` + `audit_events`), JSON/CSV/SIEM export, `login_watch` anomaly ledger, policy compliance overview.
  5. **System & Notification Config**: Registration policy, retention windows (`ops`/`events`/`backups`), SMTP / Herald notification channel testing, server diagnostics.

### DR-5 Multi-Database Backend Support (PostgreSQL / MySQL / SQLite)

To support enterprise-scale multi-tenant concurrency alongside single-node self-hosting, `persona-server` (and `persona-relay`) must support **PostgreSQL**, **MySQL**, and **SQLite**:

- **Client vs. Server boundary**: `core` / `desktop` / `cli` / `mobile` remain strictly **SQLite-only** (zero external DB dependency for local-first vaults).
- **Server storage abstraction**:
  - Enable `sqlx` features `postgres`, `mysql`, and `sqlite` on `server` (configurable via Cargo features, all enabled by default for official builds).
  - Replace direct `SqlitePool` coupling in `server/src/state.rs` and handlers with a `ServerDb` / `DbPool` abstraction (`Sqlite` | `Postgres` | `MySQL`) + dialect-aware repository methods.
  - Split migrations into per-backend directories (`server/migrations/sqlite/`, `server/migrations/postgres/`, `server/migrations/mysql/`) so DDL types (`BYTEA`/`LONGBLOB`/`BLOB`, `BIGSERIAL`/`BIGINT AUTO_INCREMENT`/`INTEGER PRIMARY KEY AUTOINCREMENT`, `TIMESTAMPTZ`/`DATETIME(6)`/`TEXT`) and conflict clauses (`ON CONFLICT DO NOTHING` vs. `INSERT IGNORE`) are native and optimal per engine.
- **Configuration**: `PERSONA_SERVER_DB_URL` (`sqlite://...`, `postgres://...`, `mysql://...`, with pool max-connections & timeout knobs), preserving `PERSONA_SERVER_DB` as a backwards-compatible SQLite path alias.

### DR-6 Org-Assisted Account Recovery (Password Reset Escrow)

Aligned with Vaultwarden's enrolled password reset:

- **Opt-in Escrow**: When enabled by an organization (`org_policies.allow_org_password_reset`) and enrolled by the member, the member encrypts their personal account recovery/symmetric key under the organization's `org_key` (or org public key) and stores it in `org_members.reset_password_key`.
- **Execution & Audit**: An `owner`/`admin` (with `manage_users`) can issue a reset recovery token and unwrap `reset_password_key` for the member without data loss. Every enrollment and reset action writes an `org_events` audit entry and triggers a notification.

### DR-7 Ephemeral Encrypted Sharing (Send)

Aligned with Bitwarden/Vaultwarden Send:

- **Zero-Knowledge Link**: The client generates a random 256-bit `send_key` and encrypts the text or file payload locally; `send_key` is placed only in the URL `#fragment` and **never transmitted to the server**.
- **Server Model (`sends`)**: Stores `id`, `account_id`, `type` (`text` | `file`), `ciphertext`, `file_path`, `size_bytes`, `password_hash` (optional Argon2id hash for access gate), `max_access_count`, `access_count`, `expires_at`, `deletion_date`, and `disabled`.
- **Endpoints & Cleanup**: Authenticated CRUD at `/api/v1/sends/*`, anonymous/password-gated public fetch at `/api/v1/sends/access/{id}`, and a periodic cleanup job purging expired sends and orphaned files.

### DR-8 Emergency Access (Trusted Contact Takeover)

Aligned with Vaultwarden Emergency Access:

- **State Machine**: `Invited` → `Accepted` → `Confirmed` → `Initiated` → `RecoveryApproved` (or `Rejected` by grantor during the wait window).
- **Modes & Key Escrow**: Supports `view` (read-only) and `takeover` (master password reset). Upon `Confirmed`, the grantor seals their personal key envelope to the grantee's `accounts.public_key` (`emergency_access.key_envelope`).
- **Wait Window**: Configurable `wait_time_days` (default 7 days); initiating access sends immediate alerts via SMTP/Herald and only releases `key_envelope` after the wait timer expires without rejection (or upon immediate grantor approval).

### DR-9 Real-Time Notification Hub (WebSocket & Push)

- **WebSocket Hub (`/api/v1/notifications/hub`)**: Authenticated via short-lived ticket or account bearer; subscribes to `(account_id)` and all `confirmed` `(org_id)` channels.
- **Event Types**: `SyncVaultUpdate` (personal/org `head_seq` bump), `OrgMemberChanged` (role/collection/revocation), `SessionRevoked` (instant client lock/logout), and `EmergencyAccessInitiated`.
- **Mobile Push Relay**: Optional hook for APNs/FCM wake-up notifications (payload contains only vault/event type, zero secrets).

### DR-10 Server-Side 2FA & SMTP Mail Flow

- **2FA Providers**: Extend server login beyond Passkey + SRP + Recovery Codes + Number Matching to support **TOTP 2FA**, **Email OTP 2FA**, **YubiKey OTP**, and **Duo Security** (including org-enforced Duo policy).
- **SMTP Mail Service (`PERSONA_SMTP_*`)**: Configurable host/port/TLS/auth with rate limiting for: email verification, org/emergency invitations, 2FA email codes, and new-device/admin-reset alerts. Master-password hints remain disabled by default to uphold zero-knowledge hygiene.

### DR-11 Org Attachments, Trash Sync, Org Machine API & Favicon Proxy

- **Org Attachments (`/api/v1/orgs/{org_id}/attachments/*`)**: Encrypted blob upload/download for shared org items, sealed under `org_key` / per-item key and counted against `organizations.storage_quota_bytes`.
- **Trash / Soft-Delete Sync**: Extend `sync_oplog` and `core` item lifecycle with `deleted_at` (soft delete) and explicit purge/restore, respecting org collection `manage` permissions.
- **Org Machine API (`org_api_keys`)**: OAuth2-style `client_id` + `client_secret` (Argon2id hashed) scoped to an `org_id` for automated member/group/collection provisioning.
- **Favicon Privacy Proxy (`/api/v1/icons/{domain}/icon.png`)**: Cached domain icon fetcher with strict SSRF/private-IP blocking so clients do not leak browsing/vault domains directly to third-party sites.
- **Web Vault Scope Note**: User-facing browser vault (`WEB-VAULT-000` in `todo.md`) remains separate from the `admin/` Enterprise Console.

## 3. Implementation Phases

| Phase       | Scope                                                      | Key Deliverables                                                                                                                                                                               |
| ----------- | ---------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Phase 1** | Multi-DB & Multi-Tenant Data Isolation (`server` + `core`) | `ServerDb` abstraction + PG/MySQL/SQLite migrations; scoping `sync_*` & `backups` by `(vault_type, vault_id)`; `accounts.public_key`; cross-tenant & 3-DB integration tests                    |
| **Phase 2** | Organizations Core Backend (`server` + `core`)             | `organizations`, `org_members` (with `reset_password_key`), `collections`, `org_groups`, `collection_access`, `org_policies`, `org_events`, org attachments, trash sync & `/api/v1/orgs/*` API |
| **Phase 3** | Enterprise `admin/` Console + `/api/v1/admin/*`            | `server` `/api/v1/admin/*` API + standalone `admin/` workspace app (dashboard, tenant/org/user/policy/audit/diagnostics)                                                                       |
| **Phase 4** | Collaboration, Real-Time & Enterprise IAM                  | Send (`DR-7`), Emergency Access (`DR-8`), WebSocket Hub (`DR-9`), Server 2FA & SMTP (`DR-10`), Org Machine API & Favicon Proxy (`DR-11`), `core`/`desktop`/`cli` integration, SCIM/SSO         |
