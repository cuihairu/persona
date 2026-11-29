# Key Hierarchy

> [English](KEY_HIERARCHY.md) | [中文](https://github.com/cuihairu/persona/blob/main/docs/KEY_HIERARCHY.zh.md)

Persona encrypts each stored item with its own random key and wraps that item key with the master key derived from the user's password.
This minimizes blast radius: a compromised item key cannot decrypt any other secret.

## Flow

1. Derive the **master key** from the master password + per-user salt via PBKDF2 (600k iterations, the count in effect for the vault being recorded in `user_auth.kdf_iterations`).
2. When creating a secret, generate a fresh 32-byte **item key**.
3. Encrypt the payload with AES-256-GCM using the item key.
4. Wrap the item key by encrypting it with AES-256-GCM under the master key.
5. Persist both `ciphertext` and `wrapped_item_key` to storage.
6. On read, unwrap the item key with the master key, then decrypt the payload.

## KDF paths in the codebase

Persona currently has six distinct password-based KDF paths. They serve different purposes and must not be conflated:

| Path                                       | Algorithm           | Parameters                                                                                                                                                                                                                                                                                                                    | Used by                                                                                                                                                                                                                                                                                                                                                             |
| ------------------------------------------ | ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Master key derivation (local vault unlock) | PBKDF2-HMAC-SHA256  | 600,000 iterations, persisted per vault in `user_auth.kdf_iterations` (migration 021). Vaults created before the column read back as 100,000 and are lazily re-wrapped to the current floor on their next unlock — the iteration count is an input to derivation, so it must be stored per vault rather than flipped in place | `core/src/crypto/keys.rs` (`MASTER_KEY_PBKDF2_ITERATIONS` / `LEGACY_MASTER_KEY_PBKDF2_ITERATIONS`), `core/src/auth/authentication.rs` (`MasterKeyService::derive_master_key` / `derive_master_key_with_iterations`; wraps item keys), `core/src/service/auth.rs` (`derive_verified_master_key`). Local only — remote auth is the SRP/Argon2id row below, not PBKDF2 |
| Export/backup encryption (PERSENC1)        | Argon2id            | m=64 MiB / t=3 / p=1 (custom `KdfParams::default`)                                                                                                                                                                                                                                                                            | `core/src/backup/file_crypto.rs` (CLI `--encrypt` export, encrypted vault backup, travel sidecar — all share the PERSENC1 format)                                                                                                                                                                                                                                   |
| Password hash verification                 | Argon2 (PHC string) | crate defaults                                                                                                                                                                                                                                                                                                                | `core/src/crypto/hashing.rs`                                                                                                                                                                                                                                                                                                                                        |
| SRP login pre-hash (remote device auth)    | Argon2id            | crate defaults (m≈19 MiB / t=2 / p=1); domain-separated salt `persona-srp-v1` ‖ server-issued salt                                                                                                                                                                                                                            | `core/src/auth/srp.rs` (`derive_srp_secret` — derives the bytes fed into the SRP-6a protocol as the "password")                                                                                                                                                                                                                                                     |
| Sync-group pairing short-code KDF          | Argon2id            | crate defaults; domain-separated salt `persona-pairing-v1` ‖ pairing salt                                                                                                                                                                                                                                                     | `core/src/sync/pairing/crypto.rs` (`derive_pairing_secret` — short pairing code → SRP "password" role)                                                                                                                                                                                                                                                              |
| Wallet keystore encryption                 | Argon2id            | crate defaults (m≈19 MiB / t=2 / p=1), random per-key salt                                                                                                                                                                                                                                                                    | `core/src/crypto/wallet_encryption/model.rs` (via `crypto/encryption.rs` `derive_key_from_password` — wraps wallet private keys)                                                                                                                                                                                                                                    |

Note: the wallet keystore row (last) is a **separate** path from PERSENC1 above — same algorithm,
different purpose and salt domain.
Do not conflate the two.

The PBKDF2 iteration count and the Argon2 parameters must be re-reviewed quarterly (see `THREAT_MODEL.md`).
When raising parameters, apply the change with a re-wrap/re-encrypt migration rather than in place,
so existing rows stay readable and legacy rows get upgraded on next write.
The master-key iteration count is persisted per vault for exactly this reason: the iteration count is an input to derivation,
so it must travel with the vault it wrapped.

> **Latest review: 2026-10-12** (`docs/review/2026-10-12-kdf-parameter-review.md`): every Argon2id path sits exactly at the OWASP floor and PERSENC1 sits above it — all kept; **PBKDF2-HMAC-SHA256 100k is below the current OWASP recommendation (600k)**, and the proposal to raise it via a re-wrap migration is registered and awaiting a decision; parameters stay unchanged until then.
>
> **Latest decision: 2026-10-16 (decided on the user's behalf)** (`docs/review/2026-10-16-kdf-decision.md`): ① PBKDF2 raised to 600k; ② lazy upgrade — the next unlock re-wraps inside the same transaction and advances `user_auth.kdf_iterations` to 600k, with no explicit migration command (deferred, not refused, while travel mode is active); ③ Argon2id stays at the OWASP floor, quarterly re-check in 2027-01. The user may overturn any of the three afterwards.

## Legacy compatibility

Older rows that lack `wrapped_item_key` are treated as legacy and will be decrypted directly with the master key.
New writes always use per-item keys.
