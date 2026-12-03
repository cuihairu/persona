# Steam Guard Tokens

> **English** | [中文](/zh/design/steam-guard)

One-line framing: Steam Guard codes (Valve's 5-character 30-second tokens) are
generated **fully offline** inside persona — the `shared_secret` is stored in the
vault, the algorithm runs locally, and no Steam API participates in code
generation. Import comes from Steam Desktop Authenticator (`.maFile`) exports
(base64 secret) or Steam-marked `otpauth://` URIs (base32 secret); an optional
server-clock calibration is the single, explicitly-unauthenticated network touch
in the whole feature.

## Algorithm (Valve's variant of TOTP)

Identical skeleton to RFC 6238 (HMAC-SHA1, 30 s period, BE64 counter, dynamic
truncation), with three deviations:

| Step              | RFC 6238       | Steam Guard                                                                                              |
| ----------------- | -------------- | -------------------------------------------------------------------------------------------------------- |
| Secret encoding   | base32         | **standard base64** (`shared_secret`, usually 20 bytes)                                                  |
| Truncation output | decimal digits | 31-bit value (`& 0x7fffffff`) reduced mod 26, five times                                                 |
| Code              | N digits       | 5 chars over the 26-letter alphabet `23456789BCDFGHJKMNPQRTVWXY` (confusable digits and vowels excluded) |

Valve has published **no official test vectors**, so correctness is pinned in
three independent layers (`core/src/crypto/steam.rs`):

1. Pinned vectors produced by `scripts/steam_guard_verify.py` — a pure
   Python-stdlib reference implementation that is semantically aligned with
   ValvePython/steam's `guard.py` and shares no code with the Rust side. Both
   entry points are locked: raw counters and unix timestamps (`time // 30`).
2. An in-process ipad/opad HMAC-SHA1 hand-rolled reference that re-derives
   every code without the `hmac` crate.
3. Structural assertions (alphabet membership, determinism, period wrapping).

A base32 secret imported from an `otpauth://` URI is normalized to the same
base64 storage form **before** storage, so both import paths produce
byte-identical code sequences.

## What is stored, what is never stored (security boundary)

An SDA `.maFile` is a single JSON file that mixes authenticator fields with
**high-risk session credentials**. The importer (`core/src/import_mafile.rs`)
splits them hard:

| maFile field                                                                                     | Disposition                                                                                                                                                                                             |
| ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `shared_secret`                                                                                  | stored (encrypted payload, standard base64)                                                                                                                                                             |
| `account_name`                                                                                   | stored (label + username)                                                                                                                                                                               |
| `serial_number`                                                                                  | stored (device identifier; not a secret)                                                                                                                                                                |
| `device_id`, `identity_secret`                                                                   | stored (SDA device id / trade-confirmation HMAC key)                                                                                                                                                    |
| `revocation_code`                                                                                | **never stored** — displayed prominently at import; the importer asks the user to confirm it was saved separately (a single-use emergency reset code belongs in offline records, not in a synced vault) |
| `uri`                                                                                            | not stored — parsed only to cross-check the base32 secret against `shared_secret` (mismatch = loud warning, `shared_secret` wins)                                                                       |
| `Session` object, `access_token`, `refresh_token`, `OAuthToken`, `SteamLoginSecure`, `WebCookie` | **never stored, never logged** — holding any of these means taking over the Steam session; they are listed at import as "NOT stored" and rejected from every storage surface                            |

Code generation reads only the encrypted payload: there is no code path where a
session credential or the revocation code reaches code generation, logs, or
sync.

## Clock calibration (optional; the only network touch)

Host clocks drift. `totp steam-time` optionally calibrates against Steam's
unauthenticated `ITwoFactorService/QueryTime` endpoint:

- **Boundary**: this is the ONLY Steam endpoint the feature names. The request
  carries no parameters, no account identifiers, no vault content; the response
  is a server timestamp. A deployment that never runs the command performs
  **zero Steam API calls**.
- The resulting offset (seconds to ADD to the local clock) is stored in the
  **CLI config file on this machine** — deliberately not in vault settings,
  which sync across devices and would poison other machines' clocks.
- Without a stored offset, codes use the plain local clock (the fallback is
  the default, not an error mode). RFC TOTP entries are never affected by the
  Steam offset.
- `--check` queries and reports without saving; `--clear` returns to the local
  clock.

The desktop app generates Steam codes through the same core dispatcher
(`core::crypto::game_token` → 5-char code + remaining-seconds countdown);
desktop-side calibration UI is a follow-up work item.

## Storage compatibility

`GameTokenData` follows the field-addition rule of credential payloads: new
fields are appended at the end as `#[serde(default)] Option`, and older
ciphertext shapes stay readable through `CredentialData::from_bytes`'s
legacy-tolerant reads (bit-for-bit round-trip verified):

| Shape   | Fields                    | Read as                                              |
| ------- | ------------------------- | ---------------------------------------------------- |
| v1      | 5 (pre-`identity_secret`) | `identity_secret`/`device_id`/`serial_number` = None |
| v2      | 7 (pre-`serial_number`)   | `serial_number` = None                               |
| current | 8                         | —                                                    |

## CLI surface

```bash
# Import SDA exports (single file or a whole directory; batch failures are
# reported per-file and skipped)
persona totp steam --identity alice --file ~/maFiles/

# Import from a Steam-marked otpauth URI (base32 → base64 normalization;
# the Steam marker — `Steam:` label or issuer=Steam — is REQUIRED so an
# ordinary RFC TOTP seed is never mis-decoded)
persona totp steam --identity alice --otpauth "otpauth://totp/Steam:alice?secret=..."

# Manual setup with the raw base64 shared_secret
persona totp setup-steam --identity alice --secret "<base64>" --account alice

# Codes (5-char, with remaining-seconds countdown; --watch refreshes)
persona totp code --id <uuid>

# Server-clock calibration
persona totp steam-time --check   # report only
persona totp steam-time           # query + save the offset
persona totp steam-time --clear   # back to the local clock
```

## Threat model notes

- **Stopped**: session-credential leakage via import (hard-rejected),
  revocation-code exfiltration through the vault (never stored), silent
  secret-encoding mistakes (base32/base64 cross-check at import), clock-drift
  code failures (optional calibration with local fallback).
- **Not claimed**: the shared_secret is as sensitive as the Steam account's
  2FA factor itself — vault compromise equals authenticator compromise, the
  same trust model as storing any TOTP seed. The revocation code deliberately
  lives outside the vault so a vault breach cannot also reset the token.
