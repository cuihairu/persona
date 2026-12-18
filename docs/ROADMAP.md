# Persona Roadmap & TODO (Detailed)

> [English](ROADMAP.md) | [中文](https://github.com/cuihairu/persona/blob/main/docs/ROADMAP.zh.md)

Priority policy (2026-09): the password-manager track targets 1Password parity first.
The wallet track stays experimental and deferred until that foundation is proven — wallet security requirements (irreversible outcomes,
signing confirmations, a transaction-level threat model) deserve a dedicated design pass of their own.
Daily task tracking lives in the root [TODO](https://github.com/cuihairu/persona/blob/main/todo.md);
this file is the milestone view.

Product position (2026-10): Persona positions as a **local-first digital identity runtime**,
not another password manager.
Password / SSH key / TOTP / Wallet / Passkey are identity _materials_;
reveal / copy / fill / sign / save are _actions_ governed by a policy engine;
scenes are organized as _identities_ under a (future) _principal_.
The 1Password-parity track below stays the capability benchmark, not the product narrative.
Concept docs: `docs/src/concepts/`.

## Milestones 0–3 – Foundation (done)

- [x] Monorepo + CI + Conventional Commits + supply-chain checks (cargo-deny, npm/pnpm audit)
- [x] Workspace v2 schema + migrations; audit logging from service/CLI
- [x] Per-item key hierarchy (wrapped item keys); SRP-like remote-auth abstraction; biometric hooks; auto-lock + re-auth for sensitive ops
- [x] CLI parity: identity/credential CRUD, TOTP (QR setup + watch), password generator, TUI, export/import (gzip + encryption), non-interactive CI mode
- [x] SSH agent: policy engine (per-key/per-host rules, rate limits, known_hosts, glob allow/deny, biometric gating), full CLI control, E2E protocol tests
- [x] Browser: Chromium extension + Native Messaging bridge (pairing, HMAC request auth, origin binding, user gesture, autofill MVP, phishing resistance); Safari host shell

## Milestone 4 – 1Password Parity (current focus)

- [x] Passkeys (WebAuthn): storage model + autofill — design at `PASSKEYS_DESIGN.md` (P1 core/CLI done incl. `passkey self-test`, P2 browser interception done incl. webauthn.io/GitHub real-site interop, P3 desktop done — PasskeyPanel list/detail/delete + approval gate + re-auth/biometric wiring + domain policy; P4.1 provider protocol + P4.4 provider audit metadata done 2026-09-24. Remaining: P4.2/P4.3 OS provider needs macOS/Windows real machines (registered as gap, same blocker as OS-autofill #13), P4.5 CXF deferred by design until the standard finalizes)
- [x] 1Password migration: 1PUX import — parser + pure import planner in core (`import_1pux`), `persona import-1pux --dry-run` plan preview (per-vault identities, mapping for 20 source categories (including cards, databases and Wi-Fi), TOTP split into dedicated credentials, skip reporting for unmapped categories/archived items/attachments)
- [x] Watchtower-class health checks: rules engine (weak/reused/expired/stale; core + CLI + desktop command layer, metadata-only reports)
- [x] Watchtower: desktop UI panel (scan with optional HIBP breach check; severity-grouped metadata-only report)
- [x] Watchtower: breach checks via HIBP k-anonymity (offline BreachChecker seam; `persona watchtower --check-breaches` + desktop `health_scan` flag; only a 5-char hash prefix leaves the machine, network failure degrades to offline rules)
- [x] Desktop app: wired to core on Tauri v2 (unlock, lists, CRUD; vault/identity/credential views; search + type/tag/favorite filters)
- [x] Desktop: TOTP display (shared core path, RFC 6238 vectors); password reveal flow (re-auth gate + 30s auto-hide + copy-once clipboard); SshKey/ApiKey/BankCard rendering
- [x] Desktop: SSH agent controls; signature approvals via in-app modal + system notification (agent stays UI-free behind an ApprovalHandler seam; CLI keeps TTY prompts unchanged)
- [x] Desktop: auto-lock end-to-end (backend event → countdown banner → enforced lock clears in-memory master key even if the frontend is gone)
- [x] Browser: polished TOTP autofill UX (chained fill after login, stale-code refetch, remaining-seconds notices, multi-candidate picker — 2026-09)
- [x] SSH agent: real-host E2E test — `ssh -T git@github.com` passed 2026-09-25 (real GitHub round-trip via `scripts/e2e-ssh-github.sh`, "successfully authenticated"; negative cases — confirm-deny, rate limiting, audit rows — closed same day; audit chain verified)
- [ ] SSH agent: Windows-specific testing and optimization — compile level closed 2026-09-28 (`cargo check --target x86_64-pc-windows-gnu` green across workspaces); runtime acceptance (named-pipe approval flow, biometric gating, NSIS installer, SSH agent named-pipe end-to-end) needs a real Windows machine — blocked on hardware, same blocker family as OS autofill (gap #13). The named-pipe SSH agent E2E closed 2026-11-03 in a remote Windows session; NSIS installer, biometric gating and the desktop approval popup remain unverified
- [x] Reproducible builds (2026-09-24: deb reproducible bit-for-bit on the same machine; toolchain pinned at 1.97.0 via `rust-toolchain.toml` + CI; `$HOME` remapped via `scripts/build-repro.sh`; remaining gaps in `docs/REPRODUCIBLE_BUILDS.md`)

## Milestone 5 – Wallet Graduation (deferred until Milestone 4; experimental today)

Existing experimental base: BTC (BIP-143 P2WPKH) / ETH (EIP-155/1559) / Solana derivation and signing on audited crates (rust-bitcoin,
alloy, bech32), CLI wallet flows, official test vectors as regression harness.

- [x] `docs/WALLET_DESIGN.md` (2026-10-13: key hierarchy inventory — BIP39 mnemonic + BIP32 xprv double-wrap under an independent wallet password, master-password rotation deliberately leaves `crypto_wallets` untouched; identity binding via `CryptoWallet.identity_id`; signing-confirmation UX policy; threat-model wallet section landed in THREAT_MODEL.md. Follow-ups landed same day: `persona wallet passwd` (atomic re-wrap of private key + mnemonic via `change_wallet_password`/`change_mnemonic_password`, new password interactive-only), backend anti-poisoning enforcement, desktop keystore arms; v2 lazy re-wrap migration still pending)
- [x] keystore JSON import/export (2026-10-13: full Web3 Secret Storage v3 — scrypt/pbkdf2 KDF (untagged params), keccak MAC verified before AES-128-CTR, geth default export factors (n=2^18,r=8,p=1) with 256MiB import memory cap, constant-time MAC compare; canonical geth spec vector + OpenSSL cross-language KDF pins as tests; CLI `wallet import/export --format keystore`)
- [x] PSBT workflow (2026-10-13: single-sig P2WPKH slice — core `crypto/transaction_psbt.rs` `export_bitcoin_psbt`/`sign_bitcoin_psbt`/`finalize_bitcoin_psbt` (BIP-174 via rust-bitcoin; finalizer self-written since the crate dropped it), CLI `wallet export-psbt/sign-psbt/finalize-psbt`; export needs no key material so watch-only wallets can prepare, sign enforces per-input witness-script ownership, finalize refuses 0/multi partial sigs and non-SIGHASH_ALL; byte-level regression anchor: direct-signing vs PSBT path produce identical raw tx; multisig `Psbt::combine` and desktop UI still open)
- [x] Signing confirmations verifying recipient address, amount, fees and chain id (anti address-poisoning) (2026-10-13: desktop confirmation modal already existed; backend enforcement landed — core `crypto/address_poisoning.rs` `detect_address_poisoning`/`enforce_poisoning_check` (first 6 + last 6 chars, case-insensitive, char-safe), CLI `create-transaction --sign` refuses spoofed recipients before the password prompt unless `--confirm-poisoning-check`, desktop `wallet_sign_transaction` enforces the same with the confirmation modal's second-confirm ack (`confirm_poisoning_check`, serde-default false); policy in `docs/WALLET_DESIGN.md` §5 + THREAT_MODEL.md wallet section)
  - [x] Desktop confirmation modal exists: from/to/amount/fee display, address-poisoning heuristic warning, password stays in the modal, signature verified before persisting
- [x] Desktop wallet UI (addresses, QR, confirmations)
- [ ] Open question: hardware wallets (Ledger/Trezor) in-scope here or a separate later track. Patrol re-check 2026-10-16: still an open design question, no decision signal

## Milestone 6 – Server & Sync (optional)

- [x] Events API, audit ingestion, metrics
- [x] Device tokens + encrypted vault-backup custody (`/api/v1/backups`: multi-device bearer tokens, streaming upload with sha256 dedup, versioned list/download/delete, retention policy; server holds PERSENC1 ciphertext only — sync phase 1, 2026-09)
- [x] Client-side backup chain (core `backup` feature: VACUUM INTO snapshot → gzip → PERSENC1, byte-compatible with `--encrypt` exports; `BackupClient` for the custody endpoints; CLI `persona backup push/list/pull/restore/delete` — push needs no master-password unlock, restore stages via a verified temp file and keeps a `.bak`; attachments are not in v1 backups, 2026-09)
- [x] Connect-like local-first secrets automation endpoint (design doc `CONNECT_AUTOMATION_DESIGN.md`, 2026-09): `connect-server/` embedded axum listener bound to `127.0.0.1` with Host-header allowlist (421 against DNS rebinding), scope tokens shown once; CLI `persona connect token create/serve`; stages 1–4 all landed
- [x] End-to-end encrypted sync (key envelopes, conflict resolution)
  - [x] Sync phase 2 core (2026-09-22): device envelopes (DR-1, X25519 `persona-dev-env-1`) + group-key hierarchy; oplog + LWW/conflict dual-version pure logic (DR-4); local sync storage (migration 014); server ciphertext relay `/api/v1/sync/*` (migration 0004: device registry / envelope custody / idempotent oplog push / cursor-paginated pull); client engine (push/pull cycles + Lamport clock + travel gate); server-holds-ciphertext-only, replay idempotence, out-of-order tolerance, master-password-rotation immunity, and two-device convergence over real TCP (offline concurrent edits keep both versions); THREAT_MODEL "E2EE sync relay" section
  - [x] Stage 3 wiring (2026-10-04 audit): desktop device-management UI (SettingsModal sync section + SyncConflictsModal), service write paths feed `record_local_change` via `attach_sync_capture`, group-key rotation with epoch optimistic-lock mutual exclusion — command-layer tests green; STORAGE_AND_SYNC.md consistent
- [x] Cross-device sync as the default sync path (design `sync-group-mode.md`): dynamic-password PAKE pairing, instruction-stream sync, three relay forms — S1 pairing protocol + zero-knowledge pairing relay + relay client + desktop command layer/UI landed 2026-10-04 (tests + `scripts/verify-sync-group-pairing.sh`, real-desktop walkthrough M6-批2/2b, i.e. M6 batch 2/2b); S2 instruction-stream convergence (snapshot watermark gate + real-TCP convergence), S3 relay forms (same `persona-server` binary, `base_url` three-way), S4 device surface (remark self-service), S5 self-rescue (encrypted backup export/restore + data-loss strong warnings) all closed 2026-10-05~10-10; status table in the design doc reconciled 2026-10-12
- [x] Documented storage/sync options: pure local, self-hosted cloud, Persona-server-assisted (`STORAGE_AND_SYNC.md`, 2026-09)

## Milestone 7 – Identity Runtime (positioning & concepts; feature track follows)

- [x] Concept docs: `docs/src/concepts/` — identity / context / material / policy / action / principal (2026-10-04)
- [x] Site copy & terminology: homepage / intro / architecture / security de-“password-manager”ed; "零知识" (zero knowledge) standardized as "本地优先 + 端到端加密" (local-first + end-to-end encryption), with the zero-knowledge term kept only for credential-storage semantics
- [x] Context-aware identity suggestion stages 1+2 (design `CONTEXT_AWARE_DESIGN.md`): core `ContextService` in `core/src/context.rs` (pure scoring: repo/project exact match 1.0 + host regex 0.8 + learned candidate 0.7, threshold 0.6, active-first tiebreak, override chain `PERSONA_CONTEXT_OVERRIDE` > repo-local `.persona/context.toml` > global `~/.persona/context.toml` > learn history > active) + `persona suggest [--json|--short]` + `persona context map/get/unmap/status` (all workspace-exempt, usable in any project dir); stage 2 (2026-10-13): `persona shell-hook [bash|zsh]` prompt snippet (⛵ candidate prefix, `PERSONA_NO_CONTEXT` opt-out, `suggest --short` feed), `persona use` one-click confirm (= `switch`, audit carries the suggestion reason when it matches the top candidate), local learning table (migration 020, default off, `persona context learn on/off/status/clear`, records cwd SHA-256 + identity only, never synced); context only suggests, never authorizes — activation stays `persona switch`. Stage 3 (2026-10-13): `persona ssh run --host` host-dimension suggestion (target-host-only signal, advisory line on stderr, `PERSONA_NO_CONTEXT` opt-out, silent degradation on any load failure) + `--identity` filter live (CLI validates the name first; agent loads only that identity’s SSH keys via `PERSONA_AGENT_IDENTITY`, unknown name loads nothing, fail-closed). Stage 4 (bridge protocol fields + desktop/browser suggestion ordering): bridge + browser halves shipped 2026-10-14 — `get_suggestions` optional `host`/`cwd` signals, response `context` field + per-item `identity`, suggested identity's credentials merged and ranked first (same core `suggest()`; `PERSONA_NO_CONTEXT` gate; silent degradation); extension popup consumes both (bridge ordering kept, identity labels, context hint; 5 helper tests); 9 CLI + 164 extension tests green; desktop tray candidate remains
- [ ] Principal / Agent scoping: optional `principal_id` in protocol & audit; per-principal action allowlists (reserved direction, no timeline commitment). Patrol re-check 2026-10-16: remains reserved, no trigger

## Ongoing quality

- [x] Threat model + periodic review process (`THREAT_MODEL.md`)
- [x] Fuzz-style parser tests: passkey clientData/creation-options parsing has a deterministic mutation harness (`core/src/crypto/passkey.rs` §12); mnemonic covered by proptest-style property tests; keystore and QR-code decoding gained deterministic mutation harnesses 2026-10-14 (byte flips / truncation / field-level tampering / forged image headers — never panic, plus dklen and pbkdf2-iteration caps the harness surfaced as hostile-input DoS). cargo-fuzz scaffolding landed 2026-10-14 (`fuzz/` is its own workspace pinned to nightly — libFuzzer needs the `-Zsanitizer` channel the root 1.97.0 pin forbids — with OpenSSH private-key import, Web3 Secret Storage v3, context.toml maps and WebAuthn creation-options targets; corpus/crash artifacts gitignored, not run in CI because no nightly runner exists). Secrets redaction policy for logs is done
- [x] KDF parameter review: both paths documented (`KEY_HIERARCHY.md`); PBKDF2 iteration count and Argon2 parameters revisited quarterly, changes applied via re-wrap/re-encrypt migrations — **latest review 2026-10-12** (`docs/review/2026-10-12-kdf-parameter-review.md`): all Argon2id paths at/above the OWASP floor (kept), PBKDF2-HMAC-SHA256 100k was 6× below the OWASP recommendation (600k) — bump proposal registered. **Decided 2026-10-16** (decided by the patrol on the user's behalf; the user may overturn it): ① PBKDF2 bumped to 600k; ② lazy upgrade — the iteration count is an input to derivation, so it is now persisted per vault (`user_auth.kdf_iterations`, migration 021) and legacy vaults are re-wrapped in the same transaction as their next unlock, password and salt unchanged, no explicit migration command (deferred while travel mode is active, since the sidecar's wrapping layer is out of scope); ③ Argon2id kept at the OWASP floor, re-check 2027-01. See `docs/review/2026-10-16-kdf-decision.md`. Pending: real-device confirmation of the unlock cost (~6×, tens of ms → 0.2–0.4 s).
