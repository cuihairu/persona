# Number Matching Authorization

> **English** | [中文](/zh/design/number-matching)

One-line framing: Persona's sensitive operations (export, new-device pairing, key-share
changes, …) gain a **second-device number confirmation**: the requesting device shows a
short CSPRNG number on its screen, and the paired approver device (phone) must **type
that number** and sign the decision with the pairing key before the operation proceeds.
Tapping "approve" alone is no longer sufficient confirmation.

References: [CISA: Implementing Number Matching in MFA Applications](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implement-number-matching-in-mfa-applications-508c.pdf),
[Microsoft Entra number matching](https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-number-match),
IETF [cross-device security BCP draft](https://datatracker.ietf.org/doc/draft-ietf-oauth-cross-device-security/).

## What it stops, what it does not (security boundary)

| Threat                                                     | Stopped | Basis                                                                                                                         |
| ---------------------------------------------------------- | ------- | ----------------------------------------------------------------------------------------------------------------------------- |
| Mis-approval / numb push-approval fatigue                  | ✅      | Typing the number forces the user to look at the requesting screen and its context                                            |
| Push bombing (mass harassment pushes)                      | ✅      | Forced input + per-minute cap + silence period after consecutive rejections                                                   |
| Relay-side tampering / forged challenges                   | ✅      | E2EE challenge envelope + signed decision; the relay only ever holds a hash                                                   |
| Device impersonation (a fake phone answering)              | ✅      | Per-device subkeys — signatures are attributable and cannot be swapped                                                        |
| Replaying an approved decision                             | ✅      | One-time challenges (any second submission after a terminal state is rejected)                                                |
| **Real-time phishing (a victim is talked into approving)** | ❌      | An attacker who relays the number the victim sees gets a valid approval — Okta/Microsoft acknowledge this boundary explicitly |
| On-device keylogging / screen peeking                      | ❌      | Out of scope for this mechanism                                                                                               |

**Conclusion (normative)**: number matching is a **transition form**; the destination is
WebAuthn passkeys (origin binding + user-presence verification — structurally
anti-phishing); see [Passkey Endgame](./passkey-endgame). This document makes no
anti-phishing claim.

## Roles

| Role      | Who                                | Duty                                                                              |
| --------- | ---------------------------------- | --------------------------------------------------------------------------------- |
| Requester | desktop vault / Connect automation | generate the challenge, display it big, seal and push it, poll the decision       |
| Approver  | paired phone                       | receive the push, **forced number input**, sign the decision                      |
| Relay     | persona-server `/api/v1/nm/*`      | challenge ledger, signature verification, anti-replay, rate limits, panic fan-out |

The key difference from the `/pairing` mailbox: NM routes are all **Bearer-gated** (device
identity comes from the token) — signature verification and throttling must key on a device
identity, which the account-less mailbox (session_id as the only capability) cannot provide.
The E2EE property is preserved: the number and context live only inside the sealed envelope;
the relay sees hashes and ciphertext only.

## Protocol

### ① Challenge generation (core, `core/src/auth/number_matching.rs`)

- Digit count configurable 3-6 (default 3); the first digit is 1-9 (no leading zero), the
  rest 0-9 — per-digit CSPRNG rejection sampling (no modulo bias).
- `txid` (client UUID) binds the whole transaction; `expires_at = now + 120s`
  (`NM_TTL_SECS`).
- One-time use: once the relay-side challenge reaches any terminal state, any further
  submission for that txid is rejected.
- Three wrong numbers (`NM_MAX_ATTEMPTS`) invalidate it (the `failed` terminal state).

### ② Context digest

`NmContext { device_name, operation, initiated_at, relying_party? }` → canonical JSON →
SHA-256 (base64). The phone **must display** the same context and signs the digest —
changing one character of the context breaks the signature.

`relying_party` is present only when the sensitive operation is an OIDC third-party login
([OIDC Provider](./oidc-provider)): the approver screen then shows the registered client
name and the provider-observed source IP of the authorize request, and the digest binds
both — a swapped or forged "website you are logging into" line invalidates the signature.
`None` serializes to nothing, so pre-existing contexts (and their digests) stay
bit-identical: older senders and receivers interoperate unchanged.

### ③ Push leg (E2EE envelope)

`seal_challenge(group_key, payload)` layout:
`txid_len(2B BE) ‖ txid ‖ nonce(12B) ‖ AES-256-GCM ciphertext(incl. 16B tag)`. Key:
`HKDF-SHA256(ikm=sync group key, salt="persona-nm-v1", info="nm-chal-v1"+txid)` — a unique
key per challenge; after decryption the payload txid is re-checked against the header. Only
the two devices holding the group key can open it.

### ④ Decision leg (Ed25519 signatures)

Per-device subkeys: `SigningKey = HKDF(group key, info="nm-sign-v1"+device_id)` — a
signature is attributable to one device; group members cannot sign for each other. The
phone enrolls its verify key with the relay once (`PUT /nm/pubkey`).

Response `NmResponseEnvelope { payload, signature }`; the signature domain is
`"persona-nm-resp-1" ‖ payload bytes as received`; payload =
`{txid, number, context_digest, decision(approve/deny/panic), same_device}`.

**Two-layer verification**: the relay verifies the signature against the enrolled key +
compares the number by hash (it stores `number_hash` and never learns the number) + TTL +
one-time use; the requester, on seeing the terminal state, **independently re-verifies**
the signature with the locally derived counterpart key (it does not trust the relay's
verdict field).

### ⑤ "It's not me" (panic)

decision = `panic`: the challenge becomes `panicked`, and the relay fans an alert out to
**every known device** (NM-enrolled ∪ devices seen in the challenge ledger, excluding the
panic submitter) via `GET /nm/alerts` (mailbox semantics, fetch consumes). The requester
locks the vault immediately and cancels the pending operation.

## Anti-bombing

| Mechanism                            | Value                                                                     | Where                                                             |
| ------------------------------------ | ------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| Challenge rate limit                 | 3 per minute per requesting device (`NM_MAX_CHALLENGES_PER_MINUTE`)       | relay, 429                                                        |
| Silence after consecutive rejections | 300s once an approver rejects 3 times in a row (`NM_DENIAL_SILENCE_SECS`) | relay, 429; an approve resets the counter                         |
| Number input box                     | plain tap-to-approve forbidden (cross-device)                             | client UI faces (this item ships the protocol + command surfaces) |

**Same-device downgrade** (the Microsoft same-device precedent): when requester =
approver, confirmation degrades to plain Approve/Deny (no number, no push) — the user is
already at this screen; typing a number means nothing. The downgraded confirmation still
goes through the same ledger (signed + one-time) so the audit trail stays uniform. It is
exempt from the per-minute cap (a local UI confirmation is not a push) but still subject
to the silence period.

## Routes (`/api/v1/nm/*`, all Bearer)

| Route                                 | Direction    | Semantics                                                                             |
| ------------------------------------- | ------------ | ------------------------------------------------------------------------------------- |
| `PUT /nm/pubkey`                      | approver     | enroll/replace this device's verify key                                               |
| `POST /nm/challenges`                 | requester    | create a challenge (throttle + silence pre-checked)                                   |
| `GET /nm/challenges/inbox`            | approver     | my pending challenges (polling does not consume; only an answer or expiry terminates) |
| `POST /nm/challenges/{txid}/response` | approver     | submit the signed decision (one-time; a second submission = 409 replay rejected)      |
| `GET /nm/challenges/{txid}`           | requester    | decision status (terminal states carry the signed response for local re-verification) |
| `GET /nm/alerts`                      | every device | panic alerts (fetch consumes)                                                         |

## Client faces

- **core**: `number_matching.rs` (pure protocol, no I/O) + `nm_http.rs` (`remote-auth`
  feature — the typed client shared by the desktop command layer and the mobile bridge).
- **Desktop**: `number_matching_begin` et al. commands + the `persona://nm-challenge`
  event (frontend big-number + context modal); real-machine UI walkthrough belongs to the
  desktop QA batch.
- **Mobile bridge**: `persona_nm_enroll / persona_nm_poll / persona_nm_respond`
  (`mobile/rust`, C ABI envelope matching the remote series). The **forced-input native
  UI** (Kotlin/Swift/ArkTS) belongs to the mobile-native batch; at the acceptance layer
  the phone is a simulated endpoint.

## Acceptance (dual-device E2E, `server/src/api/number_matching.rs` tests)

| #   | Scenario                                                                                       | Test                                                                        |
| --- | ---------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| 1   | Correct digit approves (incl. E2EE envelope open + two-layer verification)                     | `dual_device_e2e_correct_digit_approves`                                    |
| 2   | Wrong digit refused (counted) + three strikes invalidate                                       | `wrong_digit_is_refused_and_three_strikes_fail`                             |
| 3   | TTL expiry invalidates (inbox sweep + late response refused)                                   | `expired_challenge_is_invalidated`                                          |
| 4   | Replay blocked                                                                                 | `replayed_response_is_rejected`                                             |
| 5   | Rejection broadcast (requester/watcher receive, submitter does not, fetch consumes)            | `panic_rejection_broadcasts_alerts_to_every_other_device`                   |
| 6   | Rate limit / silence / approve reset                                                           | `challenge_rate_limit…`, `consecutive_denials…`, `approve_resets…`          |
| 7   | Same-device downgrade                                                                          | `same_device_downgrade_skips_the_number`                                    |
| 8   | Cross-device answer/poll, forged signature, unenrolled device, duplicate txid, unauthenticated | `cross_device…`, `forged_signature…`, `duplicate_txid…`, `unauthenticated…` |

## Related

- [OIDC Provider](./oidc-provider) (the third-party login that rides this approval leg)
- [Passkey Endgame](./passkey-endgame) (the destination factor)
- [Same-Vault Cross-Process Session Contract](./session-contract) (the host of the
  sensitive-operation gate)
- [Sync-group pairing relay](https://github.com/cuihairu/persona/blob/main/docs/sync-group-mode.md)
  (where the E2EE skeleton comes from)
- [Principal & Action Authorization Design](./principal-action) (later AUTHZ batches make
  NM one of the adjudication primitives)
