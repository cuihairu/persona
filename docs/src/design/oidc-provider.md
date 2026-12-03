# OIDC Provider (third-party login)

> **English** | [中文](/zh/design/oidc-provider)

One-line framing: persona-server grows a small **OpenID Connect Provider face** so a
third-party relying party (RP) can log a persona account in via the standard
`authorization_code + PKCE` flow — and the approval step is **not a click in a browser**:
it is the existing [number-matching](./number-matching) approval on the paired device,
with the RP's registered name and source IP bound into the signed context.

## Why hand-rolled (crate evaluation)

- `oxide-auth` 0.6.1: no OIDC face, no axum frontend, 2.5 years without a release.
- `oauth-as`: OAuth 2.1 AS only (no id_token / userinfo / discovery) and pins an
  ed25519-dalek version that conflicts with this workspace.
- Following the Kanidm precedent, the provider is **axum handlers + a pure protocol
  module** (`core/src/auth/oidc/`) + **EdDSA (Ed25519) compact JWS** over the same
  `ed25519-dalek` keys used elsewhere in auth. The server crate never imports
  ed25519-dalek: core exposes seed-based helpers (`sign_eddsa_seed` / `kid_from_seed` /
  `jwk_from_seed`) and the server handles opaque 32-byte seeds.

## Configuration (fail-closed)

| Env var                    | Effect                                                                                                       |
| -------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `PERSONA_OIDC_ISSUER`      | Enables the face; value is the issuer base URL (e.g. `https://id.example.com`). Unset = 503 on every OIDC route |
| `PERSONA_OIDC_AUTO_APPROVE`| `true` activates dynamic registrations immediately (single-operator setups). Default: land as `pending`        |

## Faces and routes

**Browser face** (no bearer; the RP's user-agent talks to these):

| Route                                  | Semantics                                                                     |
| -------------------------------------- | ----------------------------------------------------------------------------- |
| `GET /.well-known/openid-configuration`| discovery document                                                            |
| `GET /.well-known/jwks.json`           | the signing key's public JWK (EdDSA)                                          |
| `GET /oidc/authorize`                  | authorization request (JSON for RPs; HTML polling page for plain browsers)    |
| `POST /oidc/token`                     | authorization_code grant (PKCE S256 mandatory, three client-auth flavors)     |
| `GET /oidc/userinfo`                   | Bearer access token → `{ "sub": … }` and **nothing else**                     |
| `POST /oidc/register`                  | dynamic client registration (RFC 7591) → `pending` by default                 |

**Management face** (`/api/v1/oidc/*`, Bearer-gated by the existing device tokens —
the desktop is the operator's console; core ships `OidcManagementClient`):

| Route                                            | Semantics                                                                     |
| ------------------------------------------------ | ------------------------------------------------------------------------------ |
| `GET /api/v1/oidc/clients`                       | list registered RPs + status                                                    |
| `POST /api/v1/oidc/clients/{id}/status`          | activate / suspend an RP (the registration review toggle)                       |
| `GET /api/v1/oidc/authorizations/pending`        | the approval queue (optional `account_id` filter)                               |
| `POST /api/v1/oidc/authorizations/{id}/decision` | approve / deny; **approve requires the NM evidence** (see below)                |

## The login flow (RP ⇄ provider ⇄ operator's devices)

1. **Register** — the RP POSTs its redirect URIs + auth method. Status `pending`
   (or `active` under `PERSONA_OIDC_AUTO_APPROVE`). Every management action lands in
   the audit ledger (`client_registered` / `client_approved` / `client_revoked`).
2. **Authorize** — the RP redirects the user to `/oidc/authorize` with
   `response_type=code`, an exact-registered `redirect_uri`, `scope=openid`,
   `code_challenge` (S256 only — plain is rejected), optional `state`/`nonce`, and
   `login_hint` naming the persona account. Provider checks: client `active`, exact
   redirect match **before** any other validation (open-redirect defense), scope,
   PKCE shape, account exists, then a per-client rate limit (10 authorize/minute).
   The pending row lives 300 s; the request audit carries the provider-observed
   source IP.
3. **Number-matching approval** — the desktop polls the pending queue, shows who is
   asking (client name + source IP), and raises the NM challenge with that RP context.
   The phone's approval screen displays the context; the signature's context digest
   binds the RP fields ([number matching §②](./number-matching)). The desktop then
   posts the decision **with the NM evidence** (`nm_txid` + signed receipt); the
   provider re-checks the relay ledger itself: the challenge must be `approved` AND
   requested by the very device posting the decision (403 otherwise). A bystander
   device cannot approve; NM evidence alone cannot approve (the poster must be the
   requester).
4. **Code hop** — an approved decision mints a 256-bit code, stores only its SHA-256
   hash, and hands the plaintext once to the desktop (which the browser's polling
   page then receives via the redirect URL). Code TTL 120 s, single use (atomic
   consume; replay → `invalid_grant`).
5. **Token** — the RP exchanges code + PKCE verifier (+ client auth:
   `none` / `client_secret_basic` / `client_secret_post`; secrets stored hashed,
   constant-time compared; RFC 6749 §2.3.1 — `client_id` may live in the Basic
   header or the body, both present and disagreeing = uniform `invalid_client`).
   Response: `access_token` (600 s, stored hashed) + EdDSA `id_token`
   (`iss/sub/aud/azp/nonce/exp/iat/auth_time`, `amr: ["nm"]`).
6. **Userinfo** — the identity an RP can pull is the opaque account id. No email, no
   username, no profile: auth-only, no persona data leaves the server through this
   face.

## Zero-trust posture for third-party clients

- **Registration review**: new RPs land `pending`; an operator (from a paired,
  NM-enrolled device) activates or suspends them. Auto-approve is an explicit opt-in.
- **Rate limits per face**: authorize is capped per client; every management route
  requires a device bearer token; NM itself adds its anti-bombing caps.
- **Audit ledger**: `oidc_audit` records registration, review, authorize
  start/approve/deny, token issue, and every token rejection with its reason stage —
  the acceptance test walks the chain end-to-end.
- **Auth-only, no data out**: userinfo returns `sub` and nothing else; scopes are
  `openid` only.

## TTLs

| Object            | TTL    | Note                                     |
| ----------------- | ------ | ----------------------------------------- |
| Pending authorize | 300 s  | expired rows are swept on every poll      |
| Authorization code| 120 s  | single use, hash-stored                   |
| Access token      | 600 s  | hash-stored; userinfo checks expiry       |
| id_token          | 600 s  | EdDSA compact JWS, `kid` pinned in JWKS   |

## Relationship to number matching and the passkey endgame

The provider's `amr` field already records **how** a login was proven
(`["nm"]` today). Number matching is a transition form: it does not resist real-time
phishing (an attacker who relays the displayed number gets a valid approval — Okta and
Microsoft acknowledge this boundary). The destination is
[passkeys](./passkey-endgame) (WebAuthn origin binding): a future passkey assertion
slots in as `amr: ["passkey"]` with no protocol change, and the OIDC approval UI is
where that switch happens.

## Acceptance

`server/src/api/oidc/tests.rs` (11 scenarios) walks the full flow against the real
router + sqlite migrations: dynamic registration → operator activation → authorize
(pending queue, JSON face) → E2EE number-matching approval through the untouched
relay → NM-bound decision (requester-device cross-check) → 302 redirect with
`code`+`state` → token exchange (Basic + PKCE) → id_token verified against the JWKS
via core's `verify_eddsa` → userinfo `{sub}` → code replay rejected → audit chain
asserted. Negative faces: pending client cannot authorize, exact-redirect mismatch,
plain PKCE rejected, wrong verifier fails but the code survives, bystander device
403, deny terminalizes, authorize rate limit, disabled face 503, management needs
bearer, unknown `login_hint`. Core adds the protocol suite (JWS/PKCE/registration
validation, 12 tests) and the typed management client against a wire-level mock
(2 tests).

## Related

- [Number Matching Authorization](./number-matching) (the approval leg and its
  security boundary)
- [Passkey Endgame](./passkey-endgame) (the destination authentication factor)
- [Security Design](./security) (E2EE group keys, device subkeys)
