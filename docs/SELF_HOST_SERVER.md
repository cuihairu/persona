# Self-hosting persona-server (one-command startup)

> [English](SELF_HOST_SERVER.md) | [中文](https://github.com/cuihairu/persona/blob/main/docs/SELF_HOST_SERVER.zh.md)

`persona-server` is an optional sync/backup relay. It is off by default: the
desktop app and CLI are fully functional locally without configuring a server
(the privacy red line: accounts/sync default to off and are enabled explicitly).

Positioning: **pure relay + ciphertext custody**. The server only ever sees
ciphertext and minimal metadata (backups are whole-database PERSENC1 ciphertext,
sync oplog is ciphertext payload + item UUID/kind/lamport/timestamp/device public
key/envelope — for the full visible-surface list see `E2EE_SYNC_DESIGN.md` §10).
The master password never leaves the device.

> **Multi-Tenant & Enterprise Admin Roadmap**: Support for multi-tenant vault isolation, Vaultwarden-style Organizations (Family / Team / Company), RBAC Collections, and a standalone `admin/` Enterprise Console is planned in [MULTI_TENANT_ORG_DESIGN.md](./MULTI_TENANT_ORG_DESIGN.md).

## Three deployment forms (S3)

A single `persona-server` binary is the entire server-side implementation of the
sync relay, and the three deployment forms map to the S3 model: ① official
hosting = persona officially runs the same image; ② self-hosted relay = the
compose/cargo path on this page; ③ LAN self-hosted relay = the same binary bound to the
on-site device's LAN address (`PERSONA_SERVER_HOST=192.168.x.x` or the default
`0.0.0.0`). Clients only change `base_url`; the protocol is byte-for-byte
identical — consistency across the three forms comes from "one router, one test
suite", with no need for three implementations; the only differences are
deployment and transport error shapes.

## Prerequisites

- Docker (compose v2) or local cargo (inside the workspace, `cargo run -p persona-server`).
- One strong random token (for multiple devices, splitting per device is recommended).

## One-command startup (compose, recommended)

```bash
export PERSONA_SERVER_TOKEN="replace-with-a-strong-random-string"   # single device; for multiple devices see below
# export PERSONA_SERVER_TOKENS="laptop:tok1,phone:tok2"  # multi-device tokens (optional, additive)
docker compose -f docker/docker-compose.deploy.yml up -d
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:3000/health  # 200
```

Notes:

- When `PERSONA_SERVER_TOKEN` is unset, compose refuses to start (`:?` fail-closed: the server never comes up quietly with the API disabled).
- Multi-device tokens `PERSONA_SERVER_TOKENS="laptop:tok1,phone:tok2"`: device names are derived from the tokens and cannot be self-reported by clients; backup versions are attributed per device; the legacy single token is compatible as a `default` device.
- Data lands in the named volume `persona-server-data` (`/data/persona-server.db` + `/data/backups`), preserved across container restarts.
- Health checks: `GET /health` (unauthenticated); `/metrics` is unauthenticated (Prometheus text).

## Building the image locally

compose pulls `ghcr.io/<owner>/persona-server:<tag>` by default. To build your
own image:

```bash
docker build -f docker/Dockerfile.server -t persona-server:local .
# point compose's image at persona-server:local, then up -d as before
```

## Router deployment (OpenWrt / iStoreOS ipk)

The server also ships as a statically linked musl binary packaged as three
OpenWrt ipks under `packaging/openwrt/`:

| Package            | Arch                 | Contents                                                                         |
| ------------------ | -------------------- | -------------------------------------------------------------------------------- |
| `persona`          | `x86_64` / `aarch64` | `/usr/bin/persona-server`, procd init script, UCI sample                         |
| `luci-app-persona` | `all`                | LuCI package: controller, CBI settings page and status view (`Depends: persona`) |
| `app-meta-persona` | `all`                | iStore metadata: app manifest and icon (`Depends: luci-app-persona`)             |

Install `persona` first, then `luci-app-persona`, then `app-meta-persona` (the
`Depends:` chain is honored by opkg, so picking `app-meta-persona` from iStore
pulls the other two in order). Nightly builds publish the four assets
`persona-nightly-openwrt-{x86_64,aarch64}.ipk` and
`persona-nightly-openwrt-{luci-app,app-meta}-all.ipk` on the `nightly` release;
they never appear on a versioned release.

UCI stores only non-secret paths and switches (`/etc/config/persona`); the token
spec stays in a root-only file that the init script reads at start:

    echo 'phone:SECRET,tablet:SECRET2' > /etc/persona/tokens && chmod 600 /etc/persona/tokens

Enable through LuCI (Admin → Services → Persona Server, with its settings page and log
tail) or `uci set persona.main.enabled='1' && /etc/init.d/persona restart`.
Token values never appear in UCI and never in the package payload, so the
packaging surface stays zero-knowledge; a missing or unreadable token file
leaves the service fail-closed (the process still starts and `/api/v1` answers
503, while `/health` stays 200 — `server/src/auth.rs` and `packaging/openwrt/etc/init.d/persona`).

## Environment variable reference

| Variable                                      | Default               | Description                                                                                                                                                                 |
| --------------------------------------------- | --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PERSONA_SERVER_TOKEN`                        | — (one required)      | Legacy single token; if neither it nor TOKENS is configured → all of `/api/v1` returns 503 (fail-closed), `/health` still 200                                               |
| `PERSONA_SERVER_TOKENS`                       | —                     | Multi-device `name:token,…`; an invalid format fails at startup                                                                                                             |
| `PERSONA_SERVER_HOST` / `PERSONA_SERVER_PORT` | `0.0.0.0` / `3000`    | Listen surface; change HOST as needed when exposing only to the LAN/127.0.0.1                                                                                               |
| `PERSONA_SERVER_DB_URL`                       | —                     | Server database URL (`sqlite:…`, `postgres://…` / `postgresql://…`, `mysql://…`); takes precedence over `PERSONA_SERVER_DB` when set                                        |
| `PERSONA_SERVER_DB`                           | `./persona-server.db` | Legacy SQLite path alias for the event database (WAL, separate from the core identity store); used when `PERSONA_SERVER_DB_URL` is unset                                    |
| `PERSONA_SERVER_DB_MAX_CONNECTIONS`           | `5`                   | Server database connection pool size (must be ≥ 1)                                                                                                                          |
| `PERSONA_SERVER_DB_ACQUIRE_TIMEOUT_SECS`      | `10`                  | Seconds to wait when acquiring a connection from the pool (must be ≥ 1)                                                                                                     |
| `PERSONA_SERVER_BACKUP_DIR`                   | `./backups`           | Directory for encrypted backups on disk (`{uuid}.persenc`)                                                                                                                  |
| `PERSONA_SERVER_BACKUP_MAX_VERSIONS`          | `0` (unlimited)       | Deletes the oldest once exceeded (global, across devices)                                                                                                                   |
| `PERSONA_SERVER_OPS_RETENTION_DAYS`           | `0` (no cleanup)      | Sync oplog window: opening one means giving up replaying history to devices that were offline past the window; the window must be ≥ the slowest device's offline period     |
| `PERSONA_SERVER_EVENTS_RETENTION_DAYS`        | `0` (no cleanup)      | Retention for the audit event copy, sized to your SIEM ingestion cadence                                                                                                    |
| `PERSONA_HERALD_URL`                          | — (unset)             | Herald gateway base URL (e.g. `http://127.0.0.1:8080`); unset = login-awareness ledger active, notifications off                                                            |
| `PERSONA_HERALD_CHANNELS`                     | `log`                 | Comma-separated Herald channels the login NOTICE/ALERT fan-out targets                                                                                                      |
| `PERSONA_HERALD_API_KEY`                      | —                     | API key sent as `x-api-key` when Herald auth is enabled                                                                                                                     |
| `PERSONA_ADMIN_TOKEN`                         | — (unset)             | Emergency/bootstrap token for `/api/v1/admin/*` (ADMIN-001); unset disables the token rail (admin surface is 503 only when no admin principal exists at all)                |
| `PERSONA_ADMIN_ACCOUNTS`                      | — (unset)             | Comma-separated Super-Admin account ids or usernames for the OIDC/Passkey admin rail (alongside `accounts.is_super_admin` grants via `PUT /api/v1/admin/super-admins/{id}`) |

### Database engines (MT-DB-002)

The server ships native migrations per engine under
`server/migrations/{sqlite,postgres,mysql}/`; startup picks the set matching
the `PERSONA_SERVER_DB_URL` scheme and applies it idempotently. Existing
SQLite databases keep working unchanged — their `_sqlx_migrations` ledger is
untouched by the split (file contents and checksums are identical to the
pre-split layout). `persona-relay` applies only the sync/pairing subset of
the same per-engine sets, and it tolerates a database previously migrated by
a full `persona-server`. PostgreSQL requires version 12+; MySQL requires 8.0
(`utf8mb4`, CHECK constraints enforced).

## Client wiring

Backup chain (CLI): enabled only when both `PERSONA_SERVER_URL` and
`PERSONA_SERVER_TOKEN` are non-empty (fail-closed);
`persona backup push/list/pull/restore/delete`. push does not require unlocking;
restore confirms first, then takes the passphrase, swaps the database only after
the staged re-verification succeeds, and keeps the old database as `.bak`.

Sync (desktop): fill in URL + token on the Settings page's sync pane (the real
token goes into the OS keyring, only a placeholder is kept in the database) →
join/authorize/revoke in the device management area → `sync_now` push/pull. When
the first device joins, an empty group is created automatically
(`bootstrap_group_if_empty`); a revoked device's short-lived token becomes
invalid immediately (beyond waiting out the TTL), and forward secrecy for
historical ciphertext relies on manually "rotating the group key".

Login awareness (new-device / unusual-location): every SRP login attempt
(device and account domains) is ledgered in memory and classified INFO /
NOTICE / ALERT — a new device from a seen location or an established device
from a new location pages NOTICE (`warning`), a new device from a
never-seen location or a failure burst (≥3 wrong proofs in 5 minutes)
pages ALERT (`critical`); everything else stays in the ledger only. The
registry is in-memory by design: a server restart re-arms first-sighting
detection (the conservative direction for a security signal). NOTICE/ALERT
fan out fire-and-forget to a Herald gateway when `PERSONA_HERALD_URL` is
set; notifications carry device/IP/location/time/outcome only, never vault
content, and a dead gateway never blocks a login. Growth is bounded: device
entries cap at 4096 (oldest evicted), location labels cap at 4096, the event
deque at 512, and per-device notifications are throttled to one per 60 s
(events still ledger — only delivery is suppressed).
`GET /api/v1/auth/devices`
(Bearer) returns the registry: device, first/last sighting, last IP and
location label, per-location counts, success/failure counters. Peer IP comes
from the socket address; reverse-proxy deployments see the proxy's address
(the location signal then degrades to device-level — record the proxy
deployment in your threat model). The very first sighting on an empty
registry is INFO bootstrap: with zero history there is no "usual" to deviate
from.

Device authentication (SRP, DR-2): `POST /api/v1/auth/register` requires an
existing Bearer as the bootstrap chain (the client generates salt/verifier
locally and uploads them; the password never leaves the machine) → `challenge` →
`verify` exchanges it for a 15-minute short-lived token; five consecutive failures
lock for 15 minutes. The static-token path is kept coexisting (the backup chain
and event reporting are not interrupted).

## Endpoint quick reference (auth = Bearer, static or SRP short-lived)

- `/api/v1/events` (POST/GET): audit event batches ≤500/body ≤1MiB, partially deduplicated by `client_event_id`, cursor pagination.
- `/api/v1/backups` (POST/GET/DELETE): streaming to disk with a 256 MiB cap, dedup by sha256 of the newest version from the same device, download ETag=sha256.
- `/api/v1/sync/devices` (POST/GET/DELETE): device registration (public key + device name)/list/revoke; `/api/v1/sync/devices/remark` (PUT): device remarks visible to each other within the group (S4).
- `/api/v1/sync/snapshot` (PUT/GET): group snapshot watermark anchor.
- `/api/v1/sync/status` (GET): sync status.
- `/api/v1/sync/group-keys` (GET/PUT): device envelope fetch/store; `/api/v1/sync/group-key/rotate-begin` grabs the envelope write window with an epoch optimistic lock (409 = the latecomer re-reads and retries).
- `/api/v1/sync/oplog` (POST/GET): push ≤500 entries/batch idempotent (`op_id`), pull cursor-based incremental. The server neither sorts nor merges (DR-4; adjudication happens client-side with LWW + conflicting dual versions).
- `X-Persona-Vault` request header (MT-CLIENT-001, honored on `/api/v1/sync/*` and `/api/v1/backups` via `require_sync_bearer`): selects the target `VaultScope` on top of the authenticated identity. Omit it, send an empty value, or send `personal` to use the identity default (account session / enrolled SRP device → personal vault; static or unenrolled SRP token → legacy bucket). `org:<org_id>` selects the tenant org vault (`vault_type = "org"`, `vault_id = <org_id>`) with server-side enforcement: non-UTF-8, unknown selector values, or empty/>128-char org ids → **400**; tokens without an account identity (static tokens, unenrolled SRP devices) → **403**; unknown org, non-member, or `revoked` member → **404** (no existence oracle); `invited`/`accepted` member → **403**; `suspended` org → **403**. Oplog rows, devices, snapshots, group-key envelopes, sync status `head_seq`, and backup rows/retention/dedup are all partitioned by `(vault_type, vault_id)`. Note `head_seq` is the maximum global `sync_oplog.seq` written into that vault (not a per-vault row count), and pushing oplog entries requires the device to be registered inside that same vault scope.
- `/api/v1/auth/devices` (GET): login-awareness device registry (in-memory; resets on restart).
- `/api/v1/accounts/*`: account system (M2). `register`, `{id}/srp/register|challenge|verify` (SRP password authentication, the second account domain beyond DR-2 above), `{id}/passkeys/create-options|register|login-options` (WebAuthn ceremonies), `{id}/recovery-codes` (generate/verify one-time recovery codes), `{id}/devices` (POST/GET/DELETE device authorization and revocation), `{id}/sessions` (POST to create/DELETE to revoke account sessions). Write paths behind a Bearer gate: srp/register, recovery-codes generation, devices, sessions.
- `/api/v1/pairing/*`: accountless mailbox for sync-group dynamic password pairing (S1, `docs/sync-group-mode.md`; **Bearer not required**). `POST sessions` (create a session, TTL 600s), `GET|DELETE sessions/{id}` (read back salt/queue watermark/delete a session), `POST|GET messages/to-host`, `POST|GET messages/to-guest` (GET consumes; per-direction queue ≤4, payload ≤4KiB, 404 merges existence). The relay does not interpret payloads.
- `/api/v1/orgs/*`: organizations (ORG-002, account-session/SRP-device tokens only — static tokens carry no account identity). `POST|GET /` (create/list mine), `GET|PATCH|DELETE /{org_id}`, `GET|POST /{org_id}/members` (roster/invite), `POST /{org_id}/members/accept` (invitee step), `PUT /{org_id}/members/{id}/confirm` (owner/admin uploads the sealed org_key envelope), `PATCH|DELETE /{org_id}/members/{id}` (role change/remove; removal rotates `key_epoch`). Every transition lands in the `org_events` audit stream.
- `GET /api/v1/orgs/{org_id}/key-envelope` (MT-CLIENT-001): self-service fetch of the caller's own sealed `org_key` envelope so an org client can mount the vault without an owner being online. Requires an account-session/SRP token and `confirmed` membership (`require_org_bearer` + `require_org_member`): non-members and `revoked` members get **404**, `invited`/`accepted` members get **403**, suspended orgs get **403**, and a `confirmed` row whose `key_envelope` is NULL/empty gets **409** (owner must re-confirm/re-seal). Returns `{org_id, account_id, role, status, member_epoch, org_key_epoch, key_envelope}` where `key_envelope` is Base64 STANDARD of the `persona-dev-env-1` envelope (same encoding as `PUT .../members/{id}/confirm`), `member_epoch` is `org_members.epoch` and `org_key_epoch` is `organizations.key_epoch`. The server only returns ciphertext; unwrapping happens locally on the client with the member's X25519 account private key.
- `/api/v1/orgs/{org_id}/collections/*|groups/*|policies*|events` (ORG-003, RBAC): collection CRUD (`GET` lists only what the caller's grants cover, with their effective permission), `GET|PUT .../collections/{id}/access` (replace grants: `read_only`/`hide_passwords`/`manage` per member or group), group CRUD + `GET|PUT .../groups/{id}/members` (batch authorization units), `GET .../policies` + `PUT .../policies/{key}` (typo-safe known keys only), `GET .../events` (owner/admin audit stream, cursor-paginated).
- `/api/v1/orgs/{org_id}/attachments/*` (ORG-004, DR-11): org-scoped encrypted attachments counting against `storage_quota_bytes` — `POST .../attachments` (streaming upload, 32 MiB/file), `GET .../attachments[?trash=1]` (the bin is owner/admin-only), `GET .../attachments/{id}/download` (ETag = sha256), `DELETE .../attachments/{id}` (soft-delete to the bin), `POST .../attachments/{id}/restore`, `DELETE .../attachments/{id}/purge` (owner/admin hard-delete; trashed files still hold quota until purged). Assisted password reset (DR-6): `PUT|DELETE .../members/reset-password-key` (member escrow/withdrawal, gated on the `allow_org_password_reset` policy), `POST .../members/{id}/reset-password` (owner/admin one-shot escrow handover, audited).
- `/api/v1/admin/*` (ADMIN-001, DR-4): instance enterprise management. **Dual-rail auth**: `Authorization: Bearer <PERSONA_ADMIN_TOKEN>` (token rail) or a Super-Admin's account session token (from Passkey/SRP login) / Persona OIDC provider access token (OIDC/Passkey rail, requiring `is_super_admin = 1` or `PERSONA_ADMIN_ACCOUNTS`). **High-risk step-up** (`X-Admin-Reauth` header required): token rail re-presents `PERSONA_ADMIN_TOKEN`; SSO rail re-presents the session token AND requires a fresh (≤5 min) Passkey-authenticated session (`auth_method = 'passkey'`). Endpoints: `GET /overview`, `GET /orgs` + `PATCH /orgs/{id}/quota` + `POST /orgs/{id}/suspend|unsuspend` (member org API fails closed 403 while suspended), `GET /users` (`username`/`status` filters), `POST /users/{id}/lock|unlock` (locked accounts cannot mint sessions and existing session tokens fail immediately), `DELETE /users/{id}/sessions`, `GET /users/{id}/devices` + `POST /users/{id}/devices/{device_id}/revoke`, `GET /policies` + `PUT|PATCH /policies/{key}` (`registration_mode` = `open`/`invite_only`/`domain_allowlist`, `registration_allowed_domains` array, `registration_invite_code` — enforced on public `POST /accounts/register` via `invite_code`), `GET /super-admins` + `PUT|DELETE /super-admins/{account_id}` (env-bootstrap entries and last-super-admin lockout protected), `GET /login-watch[?anomalies_only=1]` (`login_watch` device/event ledger), `GET /audit` (cursor search with `action`/`resource_type`/`user_id`/`success` filters) + `GET /audit/export` (`format=csv|json|siem`, default CSV; `siem` is an NDJSON stream of flat ECS-style events). ADMIN-002..005 additions: `GET /orgs` also returns `collections_live` (non-deleted collection count); `POST /orgs/{id}/decommission` (requires `X-Admin-Reauth` and a body `confirm_name` exactly matching the org name; in one transaction purges org/member/collection/group/policy/event/attachment-metadata/org-backup tenant rows and deletes on-disk `org-attachments/{org_id}` and org `.persenc` backup files — never touching personal backups — while an instance-level `audit_events` row retains the `admin.orgs.decommission` purge summary); `GET /org-events` (`org_id`/`event_type`/`actor_account_id` filters, `ORDER BY created_at DESC, id DESC` keyset cursor pagination) + `GET /org-events/export?format=csv|json|siem`; `GET /compliance/matrix` (4 hard enterprise baseline rules + optional `allow_org_password_reset` reference + `invite_code_configured` boolean, never returning the invite code itself); `GET /diagnostics` (DB engine/health probe, uptime, retention windows, Prometheus counter summary, Herald notifier endpoint/channels plus `api_key_configured` boolean, SMTP env presence probe honestly reporting `delivery_implemented: false` until MT-RT-001 lands, Passkey/device-auth and login-watch status — never exposing secret material). Every management action lands in `audit_events` (`resource_type = 'admin'`, real actor in `user_id`); secret values are never logged.

**Standalone enterprise admin console (`admin/` package `persona-admin`, ADMIN-002..005)**: a pure static React SPA independent of `desktop/` and `website/`, depending only on `react`/`react-dom`, carrying no ambient cookies (pure `Authorization: Bearer` with `credentials: "omit"`, CSRF-immune by construction). Build and test: `pnpm install && pnpm --filter persona-admin run lint && pnpm --filter persona-admin run test && pnpm --filter persona-admin run build`; static assets land in `admin/dist/` and can be hosted by any static server or nginx without rewrite rules (`base: "./"` + hash routing). Deployment security: set `VITE_ADMIN_CONNECT_SRC="https://vault.example.com"` at build time to pin CSP `connect-src` to your instance origin (`vite.config.ts` injects the CSP `<meta>`; `frame-ancestors 'none'`, full CSP, anti-framing, `nosniff` and `Referrer-Policy: no-referrer` HTTP headers are templated in `admin/public/_headers` and `admin/deploy/nginx.conf.example` — always send them as HTTP headers in production). Both token rail (`PERSONA_ADMIN_TOKEN`) and Super-Admin account session/OIDC token rail are supported; the admin token is kept only in tab-scoped `sessionStorage` (never `localStorage`), and `X-Admin-Reauth` credentials live only in the dialog component's memory and are destroyed on close. Lock/unlock, suspend/unsuspend, org decommission, session/device revocation, registration policy changes and Super-Admin grants/revocations all force step-up re-auth, and org decommission additionally requires typing the exact org name.

**Multi-vault client and collection RBAC (`core::multi_vault`, `core::authz`, MT-CLIENT-001)**: `MultiVaultRegistry` mounts the personal vault plus multiple `confirmed` org vaults simultaneously and tracks the active `VaultTarget` (`Personal` or `Org { org_id }`); switching to an unmounted org fails with `NotFound` without changing the current vault, and unmounting the active org falls back to `Personal`. Mounting unwraps `key_envelope` locally via `open_group_key` with the member's account secret key (keys live in `Zeroizing` memory and are redacted from `Debug`). When `member_epoch < org_key_epoch` the org is marked `StaleEnvelope`: cached items remain readable, but `org_key_for_sync` refuses to hand out the superseded key for new sync encryption until `refresh_org_envelope` / `mount_org` loads an envelope matching `org_key_epoch` (stale items cannot be written under an old epoch). `OrgApiClient` (feature `remote-auth`) discovers orgs via `GET /orgs`, fetches each confirmed org's envelope and collection grants, isolates per-org failures (a single failing org is skipped/unmounted without disturbing personal or other org vaults; a failing `GET /orgs` leaves the existing registry untouched), unmounts orgs the account is no longer a member of, and builds scope-pinned `HttpSyncRemote` / `SyncAdminApi` clients (`with_vault_scope`) that send `X-Persona-Vault` on every sync push/pull/status/snapshot/device/group-key request. Collection RBAC (`CollectionPermission::{ReadOnly, HidePasswords, Manage}`, ordered `manage > hide_passwords > read_only`) mirrors the server's `effective_permission` rank and only **narrows** base `authorize` decisions: non-manage grants deny `Export`/write/`Backup`/`Sync`, `hide_passwords` allows `Use` on credentials (never `Read`/`Copy`, which would expose the secret) and `Use`/`Sign` on passkeys/SSH keys, and items in org vaults require an explicit per-collection grant (`Denied` otherwise).

## Operational notes

- Backup dedup is ciphertext-level sha256: PERSENC1's random salt+nonce makes each fresh push produce different ciphertext, so dedup only prevents retrying identical ciphertext; the version count is capped by `BACKUP_MAX_VERSIONS`.
- Once an oplog/event retention window is opened, devices that were offline past the window are filled in from their local source of truth plus idempotent re-push (backfilled verbatim with INSERT OR IGNORE), and views still converge.
- The server does not guard against tampering/rollback/withholding (the same boundary as backup custody, registered in THREAT_MODEL); the blast radius of a compromised device = all sync data visible to that device (equivalent to the local machine being compromised).
